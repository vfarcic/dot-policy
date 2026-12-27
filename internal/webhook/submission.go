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
		return s.gaveUp(ctx), nil
	}
	defer held()
	release := s.work.acquire(waiting, s.share.name, workBytes(s.request.size))
	if release == nil {
		return s.gaveUp(ctx), nil
	}
	started := false
	defer func() {
		if !started { // or judge does it
			release()
		}
	}()

	object, id, d, err := s.read(ctx)
	if errors.Is(err, errStop) {
		return d, nil
	}
	if err != nil {
		return decision{}, err
	}
	// The API server sends the same request to both entries at the same time. Only one of
	// them counts against the share.
	j, first := s.joint.enter(ctx, id, s.started.Add(s.maxWait))
	defer s.joint.leave(j)
	if first {
		started = true
		s.limits.stay(s.share)
		go s.judge(j, object, release)
	} else {
		object.Content = nil
		release()
	}
	return s.await(ctx, waiting, j), nil
}

// await waits for the judgment, for as long as this request can. Others may wait for the
// same one, with other timeouts, so each decides for itself.
func (s *submission) await(ctx, waiting context.Context, j *judgment) decision {
	patience := time.NewTimer(time.Until(s.started.Add(s.patience)))
	defer patience.Stop()
	for begun := false; !begun; {
		select {
		case <-j.begun:
			begun = true
		case <-j.done:
			return s.answer(ctx, j)
		case <-waiting.Done():
			return s.gaveUp(ctx)
		case <-patience.C:
			if s.judgesAreDown() {
				return s.gaveUp(ctx)
			}
			patience.Reset(s.patience / 10)
		}
	}
	select {
	case <-j.done:
		return s.answer(ctx, j)
	case <-ctx.Done():
		return s.gaveUp(ctx)
	}
}

func (s *submission) answer(ctx context.Context, j *judgment) decision {
	switch {
	case j.err != nil:
		return unreadable(j.err)
	case j.overShare:
		return s.gaveUp(ctx)
	}
	return s.decide(j.result, s.circumstances())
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
		if ctx.Err() != nil {
			return stop(s.gaveUp(ctx))
		}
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
		}), s.circumstances())
		return stop(d)
	}

	r := s.request
	versions := make([]any, len(s.rules))
	for i, rule := range s.rules {
		versions[i] = []any{rule.Name, rule.UID, rule.Generation}
	}
	question, err := json.Marshal([]any{
		r.UserInfo.Username, r.Operation, r.Resource, r.SubResource, r.Namespace, r.Name, object.Hash(), versions,
	})
	if err != nil {
		return nil, none, decision{}, err
	}
	return object, sha256.Sum256(question), decision{}, nil
}

// judge works on a judgment. It belongs to no request in particular: it goes on when the one
// that started it is gone, for others that wait, and once the judges are asked also without
// any. The answer has been paid for then, and clients that try again will find it.
func (s *submission) judge(j *judgment, object *judge.Object, release func()) {
	defer s.limits.leave(s.share)
	defer s.joint.finish(j)
	defer func() {
		if p := recover(); p != nil {
			j.result = s.panicked(p)
		}
	}()
	defer release()

	input := judge.Input{Object: object.Content, HasStatusSubresource: s.hasStatus}
	for _, rule := range s.rules {
		input.Rules = append(input.Rules, judge.RuleFrom(rule))
	}
	prepared, err := s.engine.Prepare(j.ctx, input)
	if err != nil { // what the API server accepted can't be judged, whatever it is
		s.log.Error(err, "Could not prepare a manifest")
		j.err = err
		return
	}
	// While the judges work, only what they are sent stays in memory.
	input.Object, object.Content = nil, nil
	release()

	if !s.share.acquire(j.ctx) {
		return // nobody waits
	}
	defer s.share.release()
	start := time.Now()
	// Known answers cost nothing.
	paid := !prepared.Free()
	if paid && !s.share.bucket.take(j.ctx, func() time.Time { return s.joint.until(j) }) {
		j.overShare = true
		return
	}
	judged := false
	if s.joint.begin(j) {
		j.result = s.ask(context.WithoutCancel(j.ctx), prepared)
		judged = !slices.ContainsFunc(j.result.Verdicts, isUnanswered)
		for _, v := range j.result.Verdicts {
			if v.Failure.ProvesOutage() { // the same for all rules
				s.share.outages.Add(start, v.Failure)
				break
			}
		}
	}
	if paid && !judged {
		s.share.bucket.giveBack()
	}
}

// ask doesn't panic, which would end the process.
func (s *submission) ask(ctx context.Context, prepared *judge.Prepared) (result judge.Result) {
	defer func() {
		if p := recover(); p != nil {
			result = s.panicked(p)
		}
	}()
	result = prepared.Judge(ctx)
	if !result.Cached {
		metrics.Judged(result.Verdicts)
	}
	return result
}

func (s *submission) panicked(p any) judge.Result {
	// The value could quote the manifest.
	s.log.Error(fmt.Errorf("panic (%T)\n%s", p, debug.Stack()), "Could not judge a manifest because of a mistake in dot-policy")
	return s.failed(judge.Failure{Component: judge.ComponentEngine, Reason: judge.ReasonInternal, Message: "dot-policy failed"})
}

// gaveUp answers a request that can't wait any longer for memory, its author's share or
// the judges, or that nobody waits for.
func (s *submission) gaveUp(ctx context.Context) decision {
	failure := judge.Failure{
		Component: judge.ComponentEngine, Reason: judge.ReasonTimeout, Interrupted: true, Message: "the judges didn't answer in time",
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		failure.Reason = judge.ReasonCanceled
	}
	return s.decide(s.failed(failure), s.circumstances())
}

func (s *submission) circumstances() circumstances {
	return circumstances{shortTimeout: s.shortTimeout, judgesAreDown: s.judgesAreDown()}
}

// judgesAreDown reports whether the request had to wait because the judges don't answer:
// at least half of the time of its share's slots, or of all slots, was lost to that. If
// not, there is a lot to judge.
func (s *submission) judgesAreDown() bool {
	return s.share.outages.Since(s.started) || s.engine != nil && s.engine.DownSince(s.started)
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
	if len(result.Verdicts) != len(s.rules) { // no verdict must never look like no violation
		return internalError()
	}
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
	case len(byKind[abandoned]) > 0:
		return canceled()
	case len(byKind[busy]) > 0:
		return tooMany()
	case len(byKind[limited]) > 0:
		return rateLimited()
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

// joint lets identical requests that come in at the same time share a judgment. They never
// share a decision, which also depends on how long each of them can wait.
type joint struct {
	mu      sync.Mutex
	running map[[sha256.Size]byte]*judgment
}

type judgment struct {
	id [sha256.Size]byte
	// ctx ends when nobody waits any more, unless the judges have been asked.
	ctx     context.Context //nolint:containedctx // it belongs to several requests
	abandon context.CancelFunc
	// begun is closed when the judges are asked, and done when there is nothing to wait
	// for any more. The fields below are set before that.
	begun, done chan struct{}
	result      judge.Result
	// err says that the manifest couldn't be prepared.
	err error
	// overShare says that the author has used up their share.
	overShare bool

	// Guarded by joint.mu.
	waiting  int
	asked    bool
	deadline time.Time // when the last request stops waiting for a slot
}

// enter joins a judgment. The first has to call judge, and each one leave.
func (j *joint) enter(ctx context.Context, id [sha256.Size]byte, deadline time.Time) (g *judgment, first bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	g, ok := j.running[id]
	if !ok {
		g = &judgment{id: id, begun: make(chan struct{}), done: make(chan struct{})}
		g.ctx, g.abandon = context.WithCancel(context.WithoutCancel(ctx))
		if j.running == nil {
			j.running = map[[sha256.Size]byte]*judgment{}
		}
		j.running[id] = g
	}
	g.waiting++
	if deadline.After(g.deadline) {
		g.deadline = deadline
	}
	return g, !ok
}

// leave says that a request doesn't wait any more.
func (j *joint) leave(g *judgment) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if g.waiting--; g.waiting == 0 && !g.asked {
		g.abandon()
		j.remove(g) // the next one must not join it
	}
}

// begin reports whether somebody still waits, so that the judges should be asked.
func (j *joint) begin(g *judgment) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	if g.waiting == 0 {
		return false
	}
	g.asked = true
	close(g.begun)
	return true
}

func (j *joint) until(g *judgment) time.Time {
	j.mu.Lock()
	defer j.mu.Unlock()
	return g.deadline
}

func (j *joint) finish(g *judgment) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.remove(g)
	g.abandon()
	close(g.done)
}

func (j *joint) remove(g *judgment) {
	if j.running[g.id] == g {
		delete(j.running, g.id)
	}
}
