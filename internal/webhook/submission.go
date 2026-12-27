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
	// warns says that this is about rules in Audit mode, which never reject.
	warns bool
	// shortTimeout says that the client left less time than the judges may need.
	shortTimeout bool
	// readLimit and readDone are called before and after the objects are read.
	readLimit, readDone func()
}

// errStop ends the work on a submission that has a decision.
var errStop = errors.New("decided")

func ignoreStop(err error) error {
	if errors.Is(err, errStop) {
		return nil
	}
	return err
}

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
	if err != nil {
		return d, ignoreStop(err)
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
	select {
	case <-j.begun:
	case <-j.done:
		return s.answer(ctx, j)
	case <-waiting.Done():
		return s.gaveUp(ctx)
	}
	select {
	case <-j.done:
		return s.answer(ctx, j)
	case <-ctx.Done():
		return s.gaveUp(ctx)
	}
}

func (s *submission) answer(ctx context.Context, j *judgment) decision {
	if j.overShare {
		return s.gaveUp(ctx)
	}
	return s.decide(j.result)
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
		return stop(s.without(unreadable(err)))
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
		if err := s.dropExempted(ctx); err != nil {
			return nil, none, decision{}, err
		}
		if len(s.rules) == 0 {
			return stop(admit(metrics.AdmissionExempted))
		}
	}
	switch {
	case object.TooDeep:
		return stop(s.without(tooDeep))
	case object.TooBig:
		return stop(s.without(tooBig(fmt.Sprintf("the manifest is too big to judge: the limit is %d bytes", limit))))
	case s.engine == nil:
		return stop(s.without(noJudges))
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

	prepared, err := s.engine.Prepare(j.ctx, s.input(object))
	if err != nil { // the API server shouldn't have accepted it
		s.log.Error(err, "Could not prepare a manifest")
		j.result = s.failed()
		return
	}
	// While the judges work, only what they are sent stays in memory.
	object.Content = nil
	release()

	if !s.share.acquire(j.ctx) {
		return // nobody waits
	}
	defer s.share.release()
	// Known answers cost nothing.
	paid := !prepared.Free()
	if paid && !s.share.bucket.take(j.ctx, func() time.Time { return s.joint.until(j) }) {
		j.overShare = true
		return
	}
	judged := false
	if s.joint.begin(j) {
		j.result = s.ask(context.WithoutCancel(j.ctx), prepared.Judge)
		judged = isJudged(j.result)
	}
	if paid && !judged {
		s.share.bucket.giveBack()
	}
}

func (s *submission) input(object *judge.Object) judge.Input {
	input := judge.Input{Object: object.Content, HasStatusSubresource: s.hasStatus}
	for _, rule := range s.rules {
		input.Rules = append(input.Rules, judge.RuleFrom(rule))
	}
	return input
}

// isJudged reports whether a judgment counts against its author's share.
func isJudged(result judge.Result) bool { return !slices.ContainsFunc(result.Verdicts, isFree) }

// ask doesn't panic, which would end the process.
func (s *submission) ask(ctx context.Context, judges func(context.Context) judge.Result) (result judge.Result) {
	defer func() {
		if p := recover(); p != nil {
			result = s.panicked(p)
		}
	}()
	result = judges(ctx)
	s.warner.saw(result)
	if !result.Cached {
		metrics.Judged(result.Verdicts)
	}
	return result
}

func (s *submission) panicked(p any) judge.Result {
	// The value could quote the manifest.
	s.log.Error(fmt.Errorf("panic (%T)\n%s", p, debug.Stack()), "Could not judge a manifest because of a mistake in dot-policy")
	return s.failed()
}

// failed is the result if dot-policy failed.
func (s *submission) failed() judge.Result {
	var result judge.Result
	for _, rule := range s.rules {
		result.Verdicts = append(result.Verdicts, judge.Verdict{Rule: rule.Name, Outcome: judge.CouldNotJudge,
			Failure: judge.Failure{Component: judge.ComponentEngine, Reason: judge.ReasonInternal, Message: "dot-policy failed"}})
	}
	return result
}

// gaveUp answers a request that can't wait any longer for memory, its author's share or
// the judges, or that nobody waits for.
func (s *submission) gaveUp(ctx context.Context) decision {
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return s.without(canceled)
	case s.shortTimeout:
		return s.without(tooShort)
	}
	return s.without(tooMany)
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

// finding is a rule that a manifest violates, or that it wasn't judged by.
type finding struct {
	rule    *policyv1alpha1.Rule
	verdict judge.Verdict
	cause
}

// decide turns verdicts, which are in the order of the rules, into an answer.
func (s *submission) decide(result judge.Result) decision {
	if len(result.Verdicts) != len(s.rules) { // no verdict must never look like no violation
		return s.without(mistake)
	}
	var violated, missing []finding
	for i, v := range result.Verdicts {
		switch f := (finding{rule: s.rules[i], verdict: v}); kindOf(v.Outcome) {
		case complies:
		case violates:
			violated = append(violated, f)
		default:
			f.cause = causeOf(v, s.shortTimeout)
			missing = append(missing, f)
		}
	}
	return s.conclude(violated, missing, result.Redacted)
}

// without answers a request that couldn't be judged by any of its rules.
func (s *submission) without(c cause) decision {
	missing := make([]finding, len(s.rules))
	for i, rule := range s.rules {
		missing[i] = finding{rule: rule, cause: c}
	}
	return s.conclude(nil, missing, nil)
}

// conclude rejects a manifest that violates a rule, or that a rule doesn't let in without
// being judged.
func (s *submission) conclude(violated, missing []finding, redacted []string) decision {
	if s.warns {
		return advise(violated, missing)
	}
	var blocked, admitted []finding
	mayBlock := !match.IsKubernetes(s.request.UserInfo.Username) && !match.NeededToRecover(s.resource, s.ownNamespace)
	for _, f := range missing {
		if mayBlock && blocksOnFailure(f.rule) {
			blocked = append(blocked, f)
		} else {
			admitted = append(admitted, f)
		}
	}
	var d decision
	advice := ""
	switch {
	case len(violated) > 0:
		d = decision{reason: metrics.AdmissionViolated, code: http.StatusForbidden}
	case len(blocked) > 0:
		reason := blockedReason(blocked)
		d, advice = rejections[reason].reject(reason), rejections[reason].advice
	case len(admitted) > 0:
		return s.unanswered(admitted)
	default:
		return admit(metrics.AdmissionComplies)
	}
	d.rules = append(namesOf(violated), namesOf(blocked)...)
	d.message = s.denial(violated, blocked, redacted, advice)
	return d
}

// unanswered admits a manifest without a verdict, visibly.
func (s *submission) unanswered(admitted []finding) decision {
	d := admit(admitted[0].reason)
	d.unjudged = true
	rules := make([]*policyv1alpha1.Rule, len(admitted))
	for i, f := range admitted {
		if rules[i] = f.rule; isFlagged(f) && d.reason == metrics.AdmissionUnjudged {
			d.reason = metrics.AdmissionFlagged
		}
	}
	d.rules, d.warnings = names(rules), unjudgedWarnings(admitted)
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
