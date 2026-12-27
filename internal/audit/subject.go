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
	"slices"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/served"
)

// subject is an object that is being audited.
type subject struct {
	run         *run
	kind        served.Kind
	object      *unstructured.Unstructured
	rules       []*policyv1alpha1.Rule
	reports     *namespaceReports
	fingerprint fingerprint // zero if there is none
}

func (s *subject) key() objectKey { return objectKey{s.kind.Resource, s.object.GetName()} }

// known reports whether the object was judged before, exactly as it is now and by
// the same rules, and it isn't time to ask again. It then marks the object as seen.
func (s *subject) known() bool {
	s.run.mu.Lock()
	defer s.run.mu.Unlock()
	if r, ok := s.reports.findings[s.key()]; ok && r.fingerprint == s.fingerprint {
		if s.retry(r) {
			return false
		}
		s.refresh(r)
		return true
	}
	if known, ok := s.reports.compliant[s.kind.Resource][s.fingerprint]; ok {
		known.seen = true
		s.reports.addCompliant(s.kind.Resource, s.fingerprint, known)
		delete(s.reports.findings, s.key())
		return true
	}
	return false
}

// retry reports whether it is time to judge an object again that couldn't be judged.
func (s *subject) retry(r *record) bool {
	for _, f := range r.findings {
		// A manifest that is too big for a model stays too big.
		if f.outcome == judge.CouldNotJudge &&
			s.run.now().Unix()-f.seconds >= int64(retryDelay(f.reason, r.attempts, s.run.config.Interval).Seconds()) {
			return true
		}
	}
	return false
}

// refresh updates what doesn't affect the verdict, such as the severity.
func (s *subject) refresh(r *record) {
	r.seen = true
	r.apiVersion, r.kind, r.uid = s.object.GetAPIVersion(), s.object.GetKind(), string(s.object.GetUID())
	for i := range r.findings {
		for _, rule := range s.rules {
			if rule.Name == r.findings[i].rule {
				r.findings[i].severity, r.findings[i].mode = rule.Spec.Severity, rule.Spec.Mode
			}
		}
	}
}

// postpone leaves an object for a later audit. Until then, the reports keep what is
// known about it, marked as outdated.
func (s *subject) postpone() {
	s.run.count(s.run.pending, s.rules)
	s.run.mu.Lock()
	defer s.run.mu.Unlock()
	s.run.pendingObjects++
	r, ok := s.reports.findings[s.key()]
	if !ok {
		return
	}
	r.outdated = r.fingerprint != s.fingerprint || s.fingerprint == fingerprint{}
	r.findings = slices.DeleteFunc(r.findings, func(f finding) bool {
		return !slices.ContainsFunc(s.rules, func(rule *policyv1alpha1.Rule) bool { return rule.Name == f.rule })
	})
	if len(r.findings) == 0 {
		delete(s.reports.findings, s.key())
		return
	}
	s.refresh(r)
}

// unsendable records why the object can't be sent to the judges.
func (s *subject) unsendable(result judge.Result) {
	if slices.ContainsFunc(result.Verdicts, func(v judge.Verdict) bool { return v.Outcome != judge.CouldNotJudge }) {
		s.judged(result)
		return
	}
	s.transient(result)
}

func (s *subject) failed(failure judge.Failure) {
	var result judge.Result
	for _, rule := range s.rules {
		result.Verdicts = append(result.Verdicts, judge.Verdict{
			Rule: rule.Name, Outcome: judge.CouldNotJudge, Failure: failure, Explanation: "Could not judge: " + failure.Message + ".",
		})
	}
	s.transient(result)
}

// transient is for an object that couldn't even be prepared, because its CRD
// couldn't be read for example. That says nothing about earlier verdicts, and
// forgetting them would cost another judgment.
func (s *subject) transient(result judge.Result) {
	s.run.mu.Lock()
	s.run.kept[s.kind.Resource] = true
	_, known := s.reports.findings[s.key()]
	s.run.mu.Unlock()
	if known {
		s.postpone()
		return
	}
	s.judged(result)
}

// judged replaces what was known about the object.
func (s *subject) judged(result judge.Result) {
	s.run.mu.Lock()
	defer s.run.mu.Unlock()
	now := s.run.now().Unix()
	previous := s.reports.findings[s.key()]
	r := &record{fingerprint: s.fingerprint, redacted: redactedFields(result.Redacted)}
	for _, v := range result.Verdicts {
		if v.Outcome.Complies() {
			r.passed++
			continue
		}
		f := finding{
			rule: v.Rule, outcome: v.Outcome, reason: string(v.Failure.Reason), message: v.Explanation, seconds: now,
		}
		if v.Outcome == judge.Violated {
			f.message = modelPrefix + f.message
		}
		// Without a request to a judge, the time says since when it has been so.
		if previous != nil && s.fingerprint == (fingerprint{}) {
			for _, p := range previous.findings {
				if p.rule == f.rule && p.outcome == f.outcome && p.message == f.message {
					f.seconds = p.seconds
				}
			}
		}
		r.findings = append(r.findings, f)
	}
	if len(r.findings) == 0 {
		delete(s.reports.findings, s.key())
		s.reports.addCompliant(s.kind.Resource, s.fingerprint, compliant{rules: uint16(min(r.passed, 1<<16-1)), seen: true})
		return
	}
	if r.failed() {
		r.attempts = 1
		if previous != nil && previous.fingerprint == s.fingerprint && previous.failed() && s.fingerprint != (fingerprint{}) {
			r.attempts = previous.attempts + 1
		}
	}
	s.refresh(r)
	s.reports.findings[s.key()] = r
}
