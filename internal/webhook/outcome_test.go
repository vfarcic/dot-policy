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
	"maps"
	"net/http"
	"slices"
	"strconv"
	"testing"

	"github.com/go-logr/logr"
	admissionv1 "k8s.io/api/admission/v1"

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

// TestOutcomes has every way in which a judgment can end, and what the webhook answers for
// a rule with the default onJudgeFailure and for one that blocks. If it fails because
// something is missing here, decide first whether the author of a manifest can cause it.
func TestOutcomes(t *testing.T) {
	type answer struct{ admits, blocks metrics.AdmissionReason }
	const model, llm, engine = judge.ComponentDecisionModel, judge.ComponentLLM, judge.ComponentEngine
	always := func(reason metrics.AdmissionReason) answer { return answer{reason, reason} }
	var (
		outageAnswer = answer{metrics.AdmissionUnjudged, metrics.AdmissionBlocked}
		authors      = always(metrics.AdmissionUnreviewable)
		big          = always(metrics.AdmissionTooBig)
		again        = always(metrics.AdmissionRateLimited)
	)
	type failure struct {
		reason    judge.Reason
		component judge.Component
	}
	failures := map[failure]answer{
		{judge.ReasonTimeout, model}: outageAnswer,
		// Provisional, see the PRD: a manifest that makes the LLM think for long can cause it.
		{judge.ReasonTimeout, llm}:    outageAnswer,
		{judge.ReasonTimeout, engine}: outageAnswer,
		// The request that waited is gone.
		{judge.ReasonCanceled, model}: always(metrics.AdmissionCanceled), {judge.ReasonCanceled, llm}: always(metrics.AdmissionCanceled),
		{judge.ReasonCanceled, engine}:   always(metrics.AdmissionCanceled),
		{judge.ReasonUnavailable, model}: outageAnswer, {judge.ReasonUnavailable, llm}: outageAnswer, {judge.ReasonUnavailable, engine}: outageAnswer,
		// Whoever sends enough can use up the quota.
		{judge.ReasonRateLimited, model}: again, {judge.ReasonRateLimited, llm}: again, {judge.ReasonRateLimited, engine}: again,
		{judge.ReasonRejected, model}: outageAnswer, {judge.ReasonRejected, llm}: outageAnswer, {judge.ReasonRejected, engine}: outageAnswer,
		{judge.ReasonRefused, model}: authors, {judge.ReasonRefused, llm}: authors, {judge.ReasonRefused, engine}: authors,
		{judge.ReasonCutOff, model}: authors, {judge.ReasonCutOff, llm}: authors, {judge.ReasonCutOff, engine}: authors,
		// Only the decision model gives answers that a manifest can't influence.
		{judge.ReasonInvalidAnswer, model}: outageAnswer, {judge.ReasonInvalidAnswer, llm}: authors, {judge.ReasonInvalidAnswer, engine}: authors,
		{judge.ReasonManifestTooBig, model}: big, {judge.ReasonManifestTooBig, llm}: big, {judge.ReasonManifestTooBig, engine}: big,
		{judge.ReasonRulesTooBig, model}: outageAnswer, {judge.ReasonRulesTooBig, llm}: outageAnswer, {judge.ReasonRulesTooBig, engine}: outageAnswer,
		{judge.ReasonInternal, model}: authors, {judge.ReasonInternal, llm}: authors, {judge.ReasonInternal, engine}: authors,
	}
	// CRDs are read from the API server, and no manifest can keep it from answering.
	for _, reason := range []judge.Reason{judge.ReasonTimeout, judge.ReasonUnavailable, judge.ReasonRejected, judge.ReasonRulesTooBig} {
		failures[failure{reason, judge.ComponentSchemas}] = outageAnswer
	}
	for _, reason := range []judge.Reason{judge.ReasonRefused, judge.ReasonCutOff, judge.ReasonInvalidAnswer, judge.ReasonInternal} { // they don't happen
		failures[failure{reason, judge.ComponentSchemas}] = authors
	}
	failures[failure{judge.ReasonCanceled, judge.ComponentSchemas}] = always(metrics.AdmissionCanceled)
	failures[failure{judge.ReasonManifestTooBig, judge.ComponentSchemas}] = big
	failures[failure{judge.ReasonRateLimited, judge.ComponentSchemas}] = again
	outcomes := map[judge.Outcome]answer{
		judge.Passed: always(metrics.AdmissionComplies), judge.Overturned: always(metrics.AdmissionComplies),
		judge.Violated: always(metrics.AdmissionViolated), judge.ManifestTooBig: big, judge.RulesTooBig: outageAnswer,
		"Unknown": authors,
	}
	for name, outcome := range constants(t, "Outcome") {
		if _, ok := outcomes[judge.Outcome(outcome)]; !ok && judge.Outcome(outcome) != judge.CouldNotJudge {
			t.Errorf("there is no decision for judge.%s", name)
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
	failures[failure{"Unknown", llm}] = authors

	codes := map[metrics.AdmissionReason]int32{
		metrics.AdmissionViolated: http.StatusForbidden, metrics.AdmissionUnreviewable: http.StatusForbidden, metrics.AdmissionTooBig: http.StatusForbidden,
		metrics.AdmissionTooShort: http.StatusGatewayTimeout, metrics.AdmissionTooMany: http.StatusTooManyRequests,
		metrics.AdmissionRateLimited: http.StatusTooManyRequests,
		metrics.AdmissionBlocked:     http.StatusServiceUnavailable, metrics.AdmissionCanceled: http.StatusGatewayTimeout,
	}
	allowed := []metrics.AdmissionReason{metrics.AdmissionComplies, metrics.AdmissionUnjudged, metrics.AdmissionFlagged}
	check := func(name string, v judge.Verdict, c circumstances, want answer) {
		t.Helper()
		for _, action := range []policyv1alpha1.JudgeFailureAction{"", policyv1alpha1.AdmitOnJudgeFailure, policyv1alpha1.BlockOnJudgeFailure} {
			h := newHandler(Limits{1, 1, 1}, Limits{1, 1, 1}, logr.Discard())
			r := rule("r", nil, "")
			r.Spec.OnJudgeFailure = action
			s := &submission{admissionHandler: h, request: &incoming{AdmissionRequest: admissionv1.AdmissionRequest{}},
				resource: match.Resource{Resource: podResource, Namespaced: true, Namespace: "a"}, rules: []*policyv1alpha1.Rule{r}}
			v.Rule = "r"
			d := s.decide(judge.Result{Verdicts: []judge.Verdict{v}}, c)
			reason := want.admits
			if action == policyv1alpha1.BlockOnJudgeFailure {
				reason = want.blocks
			}
			if d.reason != reason || d.allowed != slices.Contains(allowed, reason) || d.code != codes[reason] {
				t.Errorf("%s, onJudgeFailure %q: %+v, want %s", name, action, d, reason)
			}
			if again := d.code == http.StatusGatewayTimeout || d.code == http.StatusTooManyRequests || d.code == http.StatusServiceUnavailable; again != (d.retryAfter > 0) {
				t.Errorf("%s: try again after %d", name, d.retryAfter)
			}
			if unjudged := d.allowed && reason != metrics.AdmissionComplies; unjudged != (len(d.warnings) > 0) || !d.allowed && d.message == "" {
				t.Errorf("%s: it isn't visible: %+v", name, d)
			}
		}
	}
	for outcome, want := range outcomes {
		check(string(outcome), judge.Verdict{Outcome: outcome, Explanation: "x."}, circumstances{}, want)
	}
	for _, f := range slices.Collect(maps.Keys(failures)) {
		want, name := failures[f], string(f.component)+" "+string(f.reason)
		v := judge.Verdict{Outcome: judge.CouldNotJudge, Failure: judge.Failure{Component: f.component, Reason: f.reason, Message: "m"}}
		check(name, v, circumstances{}, want)
		// It had its full time, so neither the client's timeout nor a queue is the reason.
		check(name+", in time", v, circumstances{shortTimeout: true}, want)
		flagged := v
		flagged.Scored, flagged.Threshold = true, 0.5
		wantFlagged := want
		if want.admits == metrics.AdmissionUnjudged {
			wantFlagged.admits = metrics.AdmissionFlagged
		}
		check(name+", flagged", flagged, circumstances{}, wantFlagged)
		if f.reason == judge.ReasonTimeout {
			v.Failure.Interrupted = true
			// That time ran out is no evidence of an outage.
			check(name+", interrupted", v, circumstances{}, always(metrics.AdmissionTooMany))
			check(name+", interrupted, the judges are down", v, circumstances{judgesAreDown: true}, want)
			check(name+", interrupted, short timeout", v, circumstances{shortTimeout: true}, always(metrics.AdmissionTooShort))
			check(name+", interrupted, short timeout, the judges are down", v, circumstances{shortTimeout: true, judgesAreDown: true},
				always(metrics.AdmissionTooShort))
		}
	}
}

// TestEvidence: only the decision model can show that the judges are down for everybody.
func TestEvidence(t *testing.T) {
	for _, component := range constants(t, "Component") {
		for _, reason := range constants(t, "Reason") {
			for _, interrupted := range []bool{false, true} {
				f := judge.Failure{Component: judge.Component(component), Reason: judge.Reason(reason), Interrupted: interrupted}
				want := f.Component == judge.ComponentDecisionModel && !interrupted &&
					(f.Reason == judge.ReasonTimeout || f.Reason == judge.ReasonUnavailable)
				if f.ProvesOutage() != want {
					t.Errorf("%+v: %v", f, !want)
				}
			}
		}
	}
	if (judge.Failure{}).ProvesOutage() {
		t.Error("nothing proves an outage")
	}
	// Whatever goes wrong, no verdict isn't a good one.
	s := &submission{admissionHandler: newHandler(Limits{1, 1, 1}, Limits{1, 1, 1}, logr.Discard()), request: &incoming{},
		rules: []*policyv1alpha1.Rule{rule("a", nil, "")}}
	if d := s.decide(judge.Result{}, circumstances{}); d.allowed {
		t.Errorf("without a verdict: %+v", d)
	}
}

// TestWorstVerdict: what one rule can't tell must not hide what another says.
func TestWorstVerdict(t *testing.T) {
	h := newHandler(Limits{1, 1, 1}, Limits{1, 1, 1}, logr.Discard())
	s := &submission{admissionHandler: h, request: &incoming{}, resource: match.Resource{Resource: podResource, Namespaced: true, Namespace: "a"},
		rules: []*policyv1alpha1.Rule{rule("a", nil, ""), rule("b", nil, "")}}
	down := judge.Verdict{Outcome: judge.CouldNotJudge, Failure: judge.Failure{Component: judge.ComponentLLM, Reason: judge.ReasonUnavailable}}
	refused := judge.Verdict{Outcome: judge.CouldNotJudge, Failure: judge.Failure{Component: judge.ComponentLLM, Reason: judge.ReasonRefused}}
	violated := judge.Verdict{Outcome: judge.Violated, Explanation: "x."}
	for _, tt := range []struct {
		a, b judge.Verdict
		want metrics.AdmissionReason
	}{
		{down, violated, metrics.AdmissionViolated}, {refused, violated, metrics.AdmissionViolated},
		{down, refused, metrics.AdmissionUnreviewable}, {down, judge.Verdict{Outcome: judge.Passed}, metrics.AdmissionUnjudged},
	} {
		for _, verdicts := range [][]judge.Verdict{{tt.a, tt.b}, {tt.b, tt.a}} {
			if d := s.decide(judge.Result{Verdicts: verdicts}, circumstances{}); d.reason != tt.want {
				t.Errorf("%s, want %s", d.reason, tt.want)
			}
		}
	}
}
