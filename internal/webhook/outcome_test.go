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
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/go-logr/logr"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/match"
	"github.com/vfarcic/dot-policy/internal/metrics"
)

// constants returns the values of the constants of a type in package judge, by name.
func constants(t *testing.T, typeName string) map[string]string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "../judge/judge.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]string{}
	for _, declaration := range file.Decls {
		group, ok := declaration.(*ast.GenDecl)
		if !ok || group.Tok != token.CONST {
			continue
		}
		for _, spec := range group.Specs {
			value := spec.(*ast.ValueSpec)
			if name, ok := value.Type.(*ast.Ident); !ok || name.Name != typeName {
				continue
			}
			text, err := strconv.Unquote(value.Values[0].(*ast.BasicLit).Value)
			if err != nil {
				t.Fatal(err)
			}
			found[value.Names[0].Name] = text
		}
	}
	if len(found) == 0 {
		t.Fatalf("there are no constants of type %s", typeName)
	}
	return found
}

type failure struct {
	reason    judge.Reason
	component judge.Component
}

// outcomesAndFailures says what is counted for every way in which a judgment can end. It
// fails if there is one that nobody decided on.
func outcomesAndFailures(t *testing.T) (outcomes map[judge.Outcome]metrics.AdmissionReason, failures map[failure]metrics.AdmissionReason) {
	t.Helper()
	const model, llm, engine, schemas = judge.ComponentDecisionModel, judge.ComponentLLM, judge.ComponentEngine, judge.ComponentSchemas
	failures = map[failure]metrics.AdmissionReason{}
	for reason, want := range map[judge.Reason]metrics.AdmissionReason{
		judge.ReasonTimeout: metrics.AdmissionUnjudged, judge.ReasonUnavailable: metrics.AdmissionUnjudged,
		judge.ReasonRejected: metrics.AdmissionUnjudged, judge.ReasonCanceled: metrics.AdmissionCanceled,
		judge.ReasonRateLimited: metrics.AdmissionRateLimited, judge.ReasonRefused: metrics.AdmissionUnreviewable,
		judge.ReasonCutOff: metrics.AdmissionUnreviewable, judge.ReasonInvalidAnswer: metrics.AdmissionUnreviewable,
		judge.ReasonManifestTooBig: metrics.AdmissionTooBig, judge.ReasonRulesTooBig: metrics.AdmissionRulesTooBig,
		judge.ReasonInternal: metrics.AdmissionError, "Unknown": metrics.AdmissionError,
	} {
		for _, component := range []judge.Component{model, llm, engine, schemas} {
			failures[failure{reason, component}] = want
		}
	}
	// A manifest can't influence what the decision model answers.
	failures[failure{judge.ReasonInvalidAnswer, model}] = metrics.AdmissionUnjudged
	outcomes = map[judge.Outcome]metrics.AdmissionReason{
		judge.Passed: metrics.AdmissionComplies, judge.Overturned: metrics.AdmissionComplies, judge.Violated: metrics.AdmissionViolated,
		"Unknown": metrics.AdmissionError, "": metrics.AdmissionError,
	}
	for name, outcome := range constants(t, "Outcome") {
		switch judge.Outcome(outcome) {
		case judge.CouldNotJudge, judge.ManifestTooBig, judge.RulesTooBig: // they come with a failure
		default:
			if _, ok := outcomes[judge.Outcome(outcome)]; !ok {
				t.Errorf("there is no decision for judge.%s", name)
			}
		}
	}
	components := constants(t, "Component")
	for name, reason := range constants(t, "Reason") {
		for componentName, component := range components {
			if _, ok := failures[failure{judge.Reason(reason), judge.Component(component)}]; !ok {
				t.Errorf("there is no decision for judge.%s of judge.%s", name, componentName)
			}
		}
	}
	return outcomes, failures
}

// TestOutcomes has every way in which a judgment can end. By default only a violation that the
// judges found is rejected. With onJudgeFailure: Block it is everything that isn't known to
// comply, except for what a cluster needs to recover and what Kubernetes writes.
func TestOutcomes(t *testing.T) {
	outcomes, failures := outcomesAndFailures(t)
	codes := map[metrics.AdmissionReason]int32{
		metrics.AdmissionViolated: http.StatusForbidden, metrics.AdmissionUnreviewable: http.StatusForbidden, metrics.AdmissionTooBig: http.StatusForbidden,
		metrics.AdmissionRulesTooBig: http.StatusForbidden, metrics.AdmissionUnreadable: http.StatusForbidden,
		metrics.AdmissionTooShort: http.StatusGatewayTimeout, metrics.AdmissionCanceled: http.StatusGatewayTimeout,
		metrics.AdmissionTooMany: http.StatusTooManyRequests, metrics.AdmissionRateLimited: http.StatusTooManyRequests,
		metrics.AdmissionUnjudged: http.StatusServiceUnavailable, metrics.AdmissionError: http.StatusInternalServerError,
	}
	pods := match.Resource{Resource: podResource, Namespaced: true, Namespace: "a"}
	check := func(name string, shortTimeout bool, want metrics.AdmissionReason, answer func(*submission) decision) {
		t.Helper()
		for _, tt := range []struct {
			who      string
			username string
			resource match.Resource
			action   policyv1alpha1.JudgeFailureAction
			blocks   bool
		}{
			{"no onJudgeFailure", userJane, pods, "", false},
			{"Admit", userJane, pods, policyv1alpha1.AdmitOnJudgeFailure, false},
			{"Block", userJane, pods, policyv1alpha1.BlockOnJudgeFailure, true},
			{"Block, Kubernetes", "system:serviceaccount:kube-system:replicaset-controller", pods, policyv1alpha1.BlockOnJudgeFailure, false},
			{"Block, a Node", userJane, match.Resource{Resource: "nodes"}, policyv1alpha1.BlockOnJudgeFailure, false},
			{"Block, kube-system", userJane, match.Resource{Resource: podResource, Namespaced: true, Namespace: kubeSystem},
				policyv1alpha1.BlockOnJudgeFailure, false},
		} {
			what := name + ", " + tt.who
			r := rule("r", nil, "")
			r.Spec.OnJudgeFailure = tt.action
			request := &incoming{}
			request.UserInfo.Username = tt.username
			h := newHandler(Limits{1, 1, 1}, Limits{1, 1, 1}, logr.Discard())
			h.ownNamespace = ownNamespace
			d := answer(&submission{admissionHandler: h, request: request, resource: tt.resource, name: "x", shortTimeout: shortTimeout, rules: []*policyv1alpha1.Rule{r}})

			judged := want == metrics.AdmissionComplies || want == metrics.AdmissionViolated
			allowed := want == metrics.AdmissionComplies || !judged && !tt.blocks
			if d.allowed != allowed || d.unjudged == judged {
				t.Errorf("%s: %+v, want allowed: %v", what, d, allowed)
			}
			if d.reason != want && (!allowed || want != metrics.AdmissionUnjudged || d.reason != metrics.AdmissionFlagged) {
				t.Errorf("%s: %s, want %s", what, d.reason, want)
			}
			if visible := len(d.warnings) > 0; visible != (allowed && !judged) {
				t.Errorf("%s: warnings = %q", what, d.warnings)
			}
			if allowed {
				continue
			}
			if d.code != codes[want] || d.message == "" {
				t.Errorf("%s: %+v, want the code %d", what, d, codes[want])
			}
			// Clients try again, and people are told to, only if it can help.
			helps := d.code == http.StatusTooManyRequests || d.code == http.StatusGatewayTimeout || d.code == http.StatusServiceUnavailable
			if helps != (d.retryAfter > 0) || helps != strings.Contains(d.message, "Try again") || helps == strings.Contains(d.message, "If the rule ") {
				t.Errorf("%s: it can help to try again: %v, but after %d seconds: %s", what, helps, d.retryAfter, d.message)
			}
		}
	}
	decide := func(v judge.Verdict) func(*submission) decision {
		return func(s *submission) decision { return s.decide(judge.Result{Verdicts: []judge.Verdict{v}}) }
	}
	for outcome, want := range outcomes {
		check(string(outcome), false, want, decide(judge.Verdict{Outcome: outcome, Explanation: "x."}))
	}
	for f, want := range failures {
		name := string(f.component) + " " + string(f.reason)
		v := judge.Verdict{Outcome: judge.CouldNotJudge, Failure: judge.Failure{Component: f.component, Reason: f.reason, Message: "m"}}
		check(name, false, want, decide(v))
		// It had its full time, so neither the client's timeout nor a queue is the reason.
		check(name+", in time", true, want, decide(v))
		v.Scored, v.Threshold = true, 0.5
		check(name+", flagged", false, want, decide(v))
		if f.reason == judge.ReasonTimeout {
			v.Failure.Interrupted = true
			check(name+", interrupted", false, metrics.AdmissionTooMany, decide(v))
			check(name+", interrupted, short timeout", true, metrics.AdmissionTooShort, decide(v))
		}
	}
	for _, c := range []cause{tooMany, tooShort, canceled, tooDeep, tooBig("m"), noJudges, mistake, malformed} {
		check(c.text, false, c.reason, func(s *submission) decision { return s.without(c) })
	}
	// Whatever goes wrong, no verdict isn't a good one.
	check("no verdict", false, metrics.AdmissionError, func(s *submission) decision { return s.decide(judge.Result{}) })
	if len(rejections) != len(codes)-1 { // Violated isn't one of them
		t.Errorf("%d answers for what couldn't be judged, want %d", len(rejections), len(codes)-1)
	}
}

// TestSeveralRules: a violation always rejects, and so does a rule that blocks and wasn't
// judged. The others don't matter then.
func TestSeveralRules(t *testing.T) {
	failure := func(reason judge.Reason) judge.Verdict {
		return judge.Verdict{Outcome: judge.CouldNotJudge, Failure: judge.Failure{Component: judge.ComponentLLM, Reason: reason}}
	}
	passed, violated := judge.Verdict{Outcome: judge.Passed}, judge.Verdict{Outcome: judge.Violated, Explanation: "x."}
	down, refused := failure(judge.ReasonUnavailable), failure(judge.ReasonRefused)
	type verdict struct {
		judge.Verdict
		blocks bool
	}
	for name, tt := range map[string]struct {
		verdicts [2]verdict
		allowed  bool
		reason   metrics.AdmissionReason
		rules    string
	}{
		"a violation and an outage":          {[2]verdict{{violated, false}, {down, false}}, false, metrics.AdmissionViolated, "a"},
		"a violation and a blocked one":      {[2]verdict{{violated, false}, {down, true}}, false, metrics.AdmissionViolated, "ab"},
		"only one blocks":                    {[2]verdict{{down, false}, {down, true}}, false, metrics.AdmissionUnjudged, "b"},
		"only the other one blocks":          {[2]verdict{{refused, false}, {passed, true}}, true, metrics.AdmissionUnreviewable, "a"},
		"trying again helps only for one":    {[2]verdict{{down, true}, {refused, true}}, false, metrics.AdmissionUnreviewable, "ab"},
		"nothing blocks":                     {[2]verdict{{passed, false}, {down, false}}, true, metrics.AdmissionUnjudged, "b"},
		"the one that isn't judged complies": {[2]verdict{{passed, true}, {passed, false}}, true, metrics.AdmissionComplies, ""},
	} {
		for _, swap := range []bool{false, true} {
			s := &submission{admissionHandler: newHandler(Limits{1, 1, 1}, Limits{1, 1, 1}, logr.Discard()), request: &incoming{},
				resource: match.Resource{Resource: podResource, Namespaced: true, Namespace: "a"}}
			var result judge.Result
			for i, v := range tt.verdicts {
				r := rule(string("ab"[i]), nil, "")
				if v.blocks {
					r.Spec.OnJudgeFailure = policyv1alpha1.BlockOnJudgeFailure
				}
				s.rules, result.Verdicts = append(s.rules, r), append(result.Verdicts, v.Verdict)
			}
			if swap {
				slices.Reverse(s.rules)
				slices.Reverse(result.Verdicts)
			}
			d := s.decide(result)
			slices.Sort(d.rules)
			if d.allowed != tt.allowed || d.reason != tt.reason || strings.Join(d.rules, "") != tt.rules {
				t.Errorf("%s: %+v", name, d)
			}
		}
	}
}
