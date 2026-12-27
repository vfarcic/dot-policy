/*
Copyright The dot-policy Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package audit

import (
	"context"
	"fmt"
	"math"
	"slices"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/log"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/served"
)

// subject is an object that is being audited. It doesn't keep the object, which can be
// big.
type subject struct {
	run        *run
	kind       served.Kind
	key        objectKey
	id         uint64
	apiVersion string
	kindName   string
	uid        string
	reports    *namespaceReports
	question   seal // zero if there is none
	*tally
}

// tally is what an object adds to the numbers in the status.
type tally struct {
	rules    []*policyv1alpha1.Rule // that it has to be judged against
	exempted []exempted
	unlisted bool // there was no room for the results about the exemptions
}

// count adds the object to the numbers, or takes it out again with -1. The caller holds
// mu.
func (r *run) count(t *tally, change int32) {
	for _, rule := range t.rules {
		r.covered[rule.Name] += change
	}
	for _, e := range t.exempted {
		r.covered[e.rule.Name] += change
		r.exempted[e.rule.Name] += change
		if t.unlisted {
			r.unlistedExempt[e.rule.Name] += change
		}
	}
}

func (r *run) countPending(t *tally, change int32) {
	r.pendingObjects += int(change)
	for _, rule := range t.rules {
		r.pending[rule.Name] += change
	}
}

// look finds out what is known about an object. It returns something only if the object
// has to be judged. No object can make it panic: that would end the audit of all others.
func (r *run) look(ctx context.Context, k served.Kind, object *unstructured.Unstructured) (s *subject, prepared *judge.Prepared) {
	defer func() {
		if p := recover(); p != nil {
			// The value could quote the object.
			log.FromContext(ctx).Info("Could not prepare an object, because of a mistake in dot-policy", "resource", k.Resource.String(),
				"namespace", object.GetNamespace(), "name", object.GetName(), "panic", fmt.Sprintf("%T", p))
			if s != nil {
				s.failed("the object couldn't be prepared")
			} else { // not even its rules are known
				r.mu.Lock()
				r.kept[k.Resource] = true
				r.mu.Unlock()
				r.unreadable[k.Resource] = "an object couldn't be prepared, see the manager's log"
			}
			prepared = nil
		}
	}()
	rules, exemptions := r.covering(ctx, k, object)
	if len(rules)+len(exemptions) == 0 {
		return nil, nil
	}
	s = &subject{
		run: r, kind: k, key: objectKey{k.Resource, object.GetName()}, id: objectID(k, object.GetNamespace(), object.GetName()),
		apiVersion: object.GetAPIVersion(), kindName: object.GetKind(), uid: string(object.GetUID()),
		reports: r.reportsOf(object.GetNamespace()), tally: &tally{rules: rules, exempted: exemptions},
	}
	r.mu.Lock()
	s.exempt()
	r.count(s.tally, 1)
	r.mu.Unlock()
	if len(rules) == 0 {
		return nil, nil
	}
	input := judge.Input{Object: object.Object, HasStatusSubresource: k.HasStatus}
	for _, rule := range rules {
		input.Rules = append(input.Rules, judge.RuleFrom(rule))
	}
	prepared, err := r.engine.Prepare(ctx, input)
	if ctx.Err() != nil {
		return nil, nil
	}
	if err != nil { // only for an object or a rule that the API server shouldn't have accepted
		s.failed(err.Error())
		return nil, nil
	}
	fingerprint, ok := prepared.Fingerprint()
	if !ok {
		s.unsendable(prepared.Judge(ctx)) // asks nobody
		return nil, nil
	}
	s.question = r.seals.question(fingerprint)
	if s.known() {
		return nil, nil
	}
	return s, prepared
}

// exempt reports the rules that weren't applied, as far as there is room. The caller holds
// mu.
func (s *subject) exempt() {
	if len(s.exempted) == 0 {
		return
	}
	previous := s.reports.skipped[s.key]
	if !hasRoom(&s.reports.exempt, &s.run.exempt, len(s.exempted)) {
		s.unlisted = true
		delete(s.reports.skipped, s.key)
		return
	}
	current := &skippedObject{apiVersion: s.apiVersion, kind: s.kindName, uid: s.uid, seen: true}
	for _, e := range s.exempted {
		skipped := s.run.skipOf(e)
		if previous != nil {
			for _, p := range previous.rules {
				if p.rule == skipped.rule && p.exemption == skipped.exemption {
					skipped.seconds = p.seconds // since when it has been exempted
				}
			}
		}
		current.rules = append(current.rules, skipped)
	}
	s.reports.skipped[s.key] = current
}

// mark is what says that the object complies with all rules.
func (s *subject) mark() seal {
	return s.run.seals.complies(s.reports.namespace, s.key, s.question, len(s.rules))
}

// known reports whether the object was judged before, exactly as it is now and by
// the same rules, and it isn't time to ask again. It then marks the object as seen.
func (s *subject) known() bool {
	s.run.mu.Lock()
	defer s.run.mu.Unlock()
	if r, ok := s.reports.findings[s.key]; ok && r.answers(s.question, s.rules) {
		if r.unanswered() && s.run.now().UnixNano() >= s.retryAt(r) {
			return false
		}
		s.refresh(r)
		r.outdated = false
		return true
	}
	mark := s.mark()
	if known, ok := s.reports.compliant[s.kind.Resource][mark]; ok && int(known.rules) == len(s.rules) {
		known.seen = true
		s.reports.addCompliant(s.kind.Resource, mark, known)
		delete(s.reports.findings, s.key)
		return true
	}
	return false
}

// retryAt returns when an object that couldn't be judged is due again, in nanoseconds.
func (s *subject) retryAt(r *record) int64 {
	at := int64(math.MaxInt64)
	for _, f := range r.findings {
		// A manifest that is too big for a model stays too big.
		if seconds, ok := f.failedAt(); ok {
			at = min(at, seconds*1e9+int64(retryDelay(f.reason, r.attempts, s.run.config.Interval)))
		}
	}
	return at
}

// refresh updates what doesn't affect the verdict, such as the severity.
func (s *subject) refresh(r *record) {
	r.seen = true
	r.apiVersion, r.kind, r.uid = s.apiVersion, s.kindName, s.uid
	for i := range r.findings {
		for _, rule := range s.rules {
			if rule.Name == r.findings[i].rule {
				r.findings[i].severity, r.findings[i].mode = rule.Spec.Severity, rule.Spec.Mode
			}
		}
	}
}

// postpone leaves an object for later. Until then, the reports keep what is known about
// it, marked as outdated if it was about something else.
func (s *subject) postpone() {
	s.run.mu.Lock()
	defer s.run.mu.Unlock()
	s.run.countPending(s.tally, 1)
	r, ok := s.reports.findings[s.key]
	if !ok {
		return
	}
	if s.question != (seal{}) { // or else it isn't known whether something changed
		r.outdated = !r.answers(s.question, s.rules)
	}
	r.drop(func(f finding) bool { return !hasRule(s.rules, f.rule) })
	if len(r.findings) == 0 {
		delete(s.reports.findings, s.key)
		return
	}
	s.refresh(r)
}

// wait returns since when the object has been waiting for a judgment. What failed waits
// again from the audit in which it is due, so it comes after what waits already.
func (s *subject) wait() int64 {
	s.run.mu.Lock()
	defer s.run.mu.Unlock()
	since := s.run.Auditor.waiting.since(s.id, s.run.started)
	s.run.waiting[s.id] = since
	return since
}

// unsendable records why the object can't be sent to the judges.
func (s *subject) unsendable(result judge.Result) {
	if slices.ContainsFunc(result.Verdicts, func(v judge.Verdict) bool { return v.Outcome != judge.CouldNotJudge }) {
		s.judged(result)
		return
	}
	s.transient(result)
}

func (s *subject) failed(message string) {
	failure := judge.Failure{Component: judge.ComponentEngine, Reason: judge.ReasonInternal, Message: message}
	var result judge.Result
	for _, rule := range s.rules {
		result.Verdicts = append(result.Verdicts, judge.Verdict{
			Rule: rule.Name, Outcome: judge.CouldNotJudge, Failure: failure, Explanation: "Could not judge: " + message + ".",
		})
	}
	s.transient(result)
}

// transient is for an object that couldn't even be prepared, because its CRD
// couldn't be read for example. That says nothing about earlier verdicts, and
// forgetting them would cost another judgment. It isn't known which mark is the object's,
// so those of its kind in the namespace stay.
//
// If all that is known is that it couldn't be prepared before, this is only the same
// again. It then needs room in every audit, or else the results would add up.
func (s *subject) transient(result judge.Result) {
	s.question = seal{}
	s.run.mu.Lock()
	s.run.keptMarks[marksOf{s.reports.namespace, s.kind.Resource}] = true
	r, known := s.reports.findings[s.key]
	known = known && (r.question != (seal{}) || slices.ContainsFunc(r.findings, func(f finding) bool { return !f.isError() }))
	s.run.mu.Unlock()
	if known {
		s.postpone()
		return
	}
	s.judged(result)
}

// marksOf are the marks of a kind in a namespace.
type marksOf struct {
	namespace string
	resource  schema.GroupResource
}

// judged replaces what was known about the object. A violation stays, marked as outdated,
// if a judge failed to say whether it still is one.
func (s *subject) judged(result judge.Result) {
	s.run.mu.Lock()
	defer s.run.mu.Unlock()
	delete(s.run.waiting, s.id)
	now := s.run.now().Unix()
	previous := s.reports.findings[s.key]
	r := &record{question: s.question, redacted: redactedFields(result.Redacted)}
	size := 0
	for _, v := range result.Verdicts {
		if v.Outcome.Complies() {
			r.passed++
			continue
		}
		f := finding{
			rule: v.Rule, outcome: v.Outcome, reason: string(v.Failure.Reason), message: v.Explanation, seconds: now,
		}
		if v.Outcome == judge.Violated && !v.ByClassifier {
			f.message = modelPrefix + f.message
		}
		if previous != nil {
			for _, p := range previous.findings {
				switch {
				case p.rule != f.rule:
				case f.outcome == judge.CouldNotJudge && p.outcome == judge.Violated:
					p.reason, p.retried = f.reason, now
					f = p
				case s.question == (seal{}) && p.outcome == f.outcome && p.message == f.message:
					// Without a request to a judge, the time says since when it has been so.
					f.seconds = p.seconds
				}
			}
		}
		r.findings = append(r.findings, f)
		size += len(f.message) + len(r.redacted) + resultBytes
	}
	s.reports.dirty = true
	if len(r.findings) == 0 {
		if s.question == (seal{}) || r.passed != len(s.rules) {
			return // it can't happen, but nothing must comply by mistake
		}
		delete(s.reports.findings, s.key)
		s.reports.addCompliant(s.kind.Resource, s.mark(), compliant{rules: uint16(min(r.passed, math.MaxUint16)), seen: true})
		s.reports.unsaved += 2 * (markBytes + markNameBytes(s.kind.Resource))
		return
	}
	if s.question == (seal{}) && !hasRoom(&s.reports.unsent, &s.run.unsent, len(r.findings)) {
		for _, f := range r.findings {
			s.run.unlisted[f.rule]++
		}
		delete(s.reports.findings, s.key)
		return
	}
	if r.unanswered() {
		r.attempts = 1
		if previous != nil && previous.unanswered() && previous.answers(s.question, s.rules) {
			r.attempts = previous.attempts + 1
		}
	}
	s.refresh(r)
	s.reports.findings[s.key] = r
	s.reports.unsaved += size
}

// hasRoom reports whether results that cost no judgment can be kept, and counts them if so.
// Otherwise the caller only counts them. It holds mu.
func hasRoom(inNamespace, inAll *int, results int) bool {
	if *inNamespace+results > maxFreeInNamespace || *inAll+results > maxFree {
		return false
	}
	*inNamespace += results
	*inAll += results
	return true
}

// resultBytes is about what a result takes in a report besides its texts.
const resultBytes = 800
