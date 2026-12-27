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

package webhook

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/match"
	"github.com/vfarcic/dot-policy/internal/metrics"
)

// submission is a manifest that may have to be judged.
type submission struct {
	*admissionHandler
	request   *incoming
	resource  match.Resource
	hasStatus bool
	rules     []*policyv1alpha1.Rule
	name      string // empty if it is generated
	share     *share
	started   time.Time
	// shortTimeout is one of the circumstances.
	shortTimeout bool
	// readLimit and readDone are called before and after the objects are read.
	readLimit, readDone func()
}

// errStop ends the work on a submission that has a decision.
var errStop = errors.New("decided")

// run takes what a request needs from its author's share, in an order in which requests
// can't wait for each other: a little memory for the whole time, a lot of it while the
// manifest is read and prepared, and then a slot at the judges.
func (s *submission) run(ctx context.Context) (decision, error) {
	waiting, cancel := context.WithDeadline(ctx, s.started.Add(s.maxWait))
	defer cancel()
	s.share = s.limits.join(&s.request.AdmissionRequest)
	defer s.limits.leave(s.share)
	held := s.held.acquire(waiting, s.share.name, heldBytes(s.request.size))
	if held == nil {
		return s.gaveUp(), nil
	}
	defer held()
	release := s.work.acquire(waiting, s.share.name, workBytes(s.request.size))
	if release == nil {
		return s.gaveUp(), nil
	}
	defer release()

	object, id, d, err := s.read(ctx)
	if errors.Is(err, errStop) {
		return d, nil
	}
	if err != nil {
		return decision{}, err
	}
	// The API server sends the same request to both entries at the same time. Only one of
	// them counts against the share.
	j, first := s.joint.enter(id)
	if first {
		defer s.joint.leave(id, j) // also after a panic
		j.decision = s.judge(ctx, waiting, object, release)
		return j.decision, nil
	}
	object.Content = nil
	release()
	select {
	case <-j.done:
		return j.decision, nil
	case <-ctx.Done():
		return s.gaveUp(), nil
	}
}

// read reads the objects. With errStop, there is nothing to judge. Otherwise it returns
// the object and an ID of the question.
func (s *submission) read(ctx context.Context) (*judge.Object, [sha256.Size]byte, decision, error) {
	var none [sha256.Size]byte
	stop := func(d decision) (*judge.Object, [sha256.Size]byte, decision, error) { return nil, none, d, errStop }
	limit := judge.DefaultMaxManifestBytes
	if s.engine != nil {
		limit = s.engine.MaxManifestBytes()
	}
	s.readLimit()
	object, old, err := s.request.objects(s.hasStatus, limit)
	s.readDone()
	if err != nil {
		return stop(unreadable(err))
	}
	if s.name == "" {
		s.name = object.Name
	}
	if s.request.Operation == updateOperation {
		switch judge.Compare(old, object) {
		case judge.Unchanged:
			return stop(admit(metrics.AdmissionUnchanged))
		case judge.FinalizersRemoved:
			return stop(admit(metrics.AdmissionDeleting))
		}
	}
	if s.rules = s.notForOwners(object); len(s.rules) == 0 {
		return stop(admit(metrics.AdmissionKubernetes))
	}
	if s.request.Name == "" {
		if s.rules, err = s.notExempted(ctx, s.resource, s.name, s.rules); err != nil {
			return nil, none, decision{}, err
		}
		if len(s.rules) == 0 {
			return stop(admit(metrics.AdmissionExempted))
		}
	}
	switch {
	case object.TooDeep:
		return stop(tooDeep())
	case object.TooBig:
		return stop(tooBig(fmt.Sprintf("the manifest is too big to judge: the limit is %d bytes", limit)))
	case s.engine == nil:
		d := s.decide(s.failed(judge.Failure{
			Component: judge.ComponentEngine, Reason: judge.ReasonUnavailable, Message: "there are no judges: " + s.noEngine,
		}), circumstances{})
		return stop(d)
	}

	r := s.request
	question, err := json.Marshal([]any{
		r.UserInfo.Username, r.Operation, r.Resource, r.SubResource, r.Namespace, r.Name, isDryRun(r), s.shortTimeout,
		object.Hash(), old.Hash(), names(s.rules),
	})
	if err != nil {
		return nil, none, decision{}, err
	}
	return object, sha256.Sum256(question), decision{}, nil
}

func (s *submission) judge(ctx, waiting context.Context, object *judge.Object, release func()) decision {
	input := judge.Input{Object: object.Content, HasStatusSubresource: s.hasStatus}
	for _, rule := range s.rules {
		input.Rules = append(input.Rules, judge.RuleFrom(rule))
	}
	prepared, err := s.engine.Prepare(ctx, input)
	if err != nil { // what the API server accepted can't be judged, whatever it is
		s.log.Error(err, "Could not prepare a manifest")
		return unreadable(err)
	}
	// While the judges work, only what they are sent stays in memory.
	input.Object, object.Content = nil, nil
	release()

	if !s.share.acquire(waiting, s.started, s.patience) {
		return s.gaveUp()
	}
	start := time.Now()
	// Known answers cost nothing.
	paid := !prepared.Free()
	if paid && !s.share.bucket.take(waiting) {
		s.share.release(start, false)
		return s.gaveUp()
	}
	deadline, _ := ctx.Deadline()
	c := circumstances{
		shortTimeout: s.shortTimeout,
		queued:       time.Until(deadline) < s.needed() && !s.share.judgesFail(s.started),
	}
	// It goes on if the request can't wait for it, and keeps its slot. The answer has been
	// paid for, and clients that try again will find it.
	results := make(chan judge.Result, 1)
	go func() {
		result := s.ask(context.WithoutCancel(ctx), prepared)
		results <- result
		unanswered := slices.ContainsFunc(result.Verdicts, func(v judge.Verdict) bool { return kindOf(v, circumstances{}) == outage })
		if unanswered && paid {
			s.share.bucket.giveBack()
		}
		s.share.release(start, unanswered)
	}()
	var result judge.Result
	select {
	case result = <-results:
	case <-ctx.Done():
		result = s.failed(judge.Failure{
			Component: judge.ComponentEngine, Reason: judge.ReasonTimeout, Interrupted: true, Message: "the judges didn't answer in time",
		})
	}
	return s.decide(result, c)
}

// ask doesn't panic, which would end the process.
func (s *submission) ask(ctx context.Context, prepared *judge.Prepared) (result judge.Result) {
	defer func() {
		if p := recover(); p != nil {
			// The value could quote the manifest.
			s.log.Error(fmt.Errorf("panic (%T)\n%s", p, debug.Stack()), "Could not judge a manifest because of a mistake in dot-policy")
			result = s.failed(judge.Failure{Component: judge.ComponentEngine, Reason: judge.ReasonInternal, Message: "dot-policy failed"})
		}
	}()
	result = prepared.Judge(ctx)
	if !result.Cached {
		metrics.Judged(result.Verdicts)
	}
	return result
}

// gaveUp answers a request that waited too long for its author's share.
func (s *submission) gaveUp() decision {
	switch {
	case s.shortTimeout:
		return tooShort()
	case s.share.judgesFail(s.started):
		d := s.decide(s.failed(judge.Failure{
			Component: judge.ComponentEngine, Reason: judge.ReasonTimeout, Message: "the judges don't answer in time",
		}), circumstances{})
		return d
	}
	return tooMany()
}

func (s *submission) failed(failure judge.Failure) judge.Result {
	var result judge.Result
	for _, rule := range s.rules {
		result.Verdicts = append(result.Verdicts, judge.Verdict{Rule: rule.Name, Outcome: judge.CouldNotJudge, Failure: failure})
	}
	return result
}

// notForOwners returns the rules that apply to what a Kubernetes controller creates:
// those that didn't see the owner. Otherwise a rule that names only pods could be avoided
// by creating a Deployment. For everybody else it returns all rules.
func (s *submission) notForOwners(object *judge.Object) []*policyv1alpha1.Rule {
	if !match.IsKubernetes(s.request.UserInfo.Username) {
		return s.rules
	}
	u := &unstructured.Unstructured{Object: map[string]any{"metadata": map[string]any{"ownerReferences": object.Owners}}}
	owners := match.CreatedFor(s.request.UserInfo.Username, groupResource(s.resource), u)
	if len(owners) == 0 {
		return s.rules
	}
	var rules []*policyv1alpha1.Rule
	for _, rule := range s.rules {
		for _, owner := range owners {
			if !match.Covers(rule.Spec.Match, match.Resource{
				Group: owner.Group, Resource: owner.Resource, Namespaced: true, Namespace: s.resource.Namespace,
			}, s.excludedNamespaces) {
				rules = append(rules, rule)
				break
			}
		}
	}
	return rules
}

// finding is a rule that keeps a manifest out, or would.
type finding struct {
	rule    *policyv1alpha1.Rule
	verdict judge.Verdict
}

// decide turns verdicts, which are in the order of the rules, into an answer.
func (s *submission) decide(result judge.Result, c circumstances) decision {
	var d decision
	byKind := map[verdictKind][]finding{}
	for i, v := range result.Verdicts {
		kind := kindOf(v, c)
		byKind[kind] = append(byKind[kind], finding{s.rules[i], v})
	}
	var blocked, unjudged []finding
	mayBlock := !match.IsKubernetes(s.request.UserInfo.Username) && !match.NeededToRecover(s.resource, s.ownNamespace)
	for _, f := range byKind[outage] {
		if blocksOnFailure(f.rule) && mayBlock {
			blocked = append(blocked, f)
		} else {
			unjudged = append(unjudged, f)
		}
	}
	violated, unreviewable := byKind[violates], byKind[authorsFault]
	switch {
	case len(violated) > 0:
		d = decision{reason: metrics.AdmissionViolated, code: http.StatusForbidden}
	case len(byKind[tooBigToJudge]) > 0:
		return tooBig(byKind[tooBigToJudge][0].verdict.Failure.Message)
	case len(unreviewable) > 0:
		d = decision{reason: metrics.AdmissionUnreviewable, code: http.StatusForbidden}
	case len(byKind[tooLittleTime]) > 0:
		return tooShort()
	case len(byKind[overShare]) > 0:
		return tooMany()
	case len(blocked) > 0:
		d = decision{reason: metrics.AdmissionBlocked, code: http.StatusServiceUnavailable, retryAfter: retryBlocked}
	case len(unjudged) > 0:
		return s.unanswered(unjudged)
	default:
		return admit(metrics.AdmissionComplies)
	}
	d.rules = append(append(namesOf(violated), namesOf(unreviewable)...), namesOf(blocked)...)
	d.message = s.denial(violated, unreviewable, blocked, result.Redacted)
	return d
}

// unanswered admits a manifest without a verdict, visibly.
func (s *submission) unanswered(unjudged []finding) decision {
	d := admit(metrics.AdmissionUnjudged)
	rules := make([]*policyv1alpha1.Rule, len(unjudged))
	for i, f := range unjudged {
		if rules[i] = f.rule; isFlagged(f) {
			d.reason = metrics.AdmissionFlagged
		}
	}
	d.rules, d.warnings = names(rules), unjudgedWarnings(unjudged)
	if s.engine != nil && !isDryRun(s.request) {
		s.unjudged(rules)
	}
	return d
}

// isFlagged reports whether the decision model found a violation that nobody confirmed.
func isFlagged(f finding) bool { return f.verdict.Scored && f.verdict.Score < f.verdict.Threshold }

func names(rules []*policyv1alpha1.Rule) []string {
	list := make([]string, len(rules))
	for i, rule := range rules {
		list[i] = rule.Name
	}
	return list
}

func namesOf(findings []finding) []string {
	list := make([]string, len(findings))
	for i, f := range findings {
		list[i] = f.rule.Name
	}
	return list
}

// joint lets identical requests that come in at the same time share a decision.
type joint struct {
	mu      sync.Mutex
	running map[[sha256.Size]byte]*jointDecision
}

type jointDecision struct {
	done     chan struct{}
	decision decision // set before done is closed
}

func (j *joint) enter(id [sha256.Size]byte) (d *jointDecision, first bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if d, ok := j.running[id]; ok {
		return d, false
	}
	if j.running == nil {
		j.running = map[[sha256.Size]byte]*jointDecision{}
	}
	d = &jointDecision{done: make(chan struct{}), decision: internalError()} // in case of a panic
	j.running[id] = d
	return d, true
}

func (j *joint) leave(id [sha256.Size]byte, d *jointDecision) {
	j.mu.Lock()
	defer j.mu.Unlock()
	delete(j.running, id)
	close(d.done)
}
