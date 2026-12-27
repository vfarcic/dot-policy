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
	"net/http"

	admissionv1 "k8s.io/api/admission/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/match"
	"github.com/vfarcic/dot-policy/internal/metrics"
)

type uid = types.UID

// submission is a manifest that has to be judged.
type submission struct {
	*admissionHandler
	request   *admissionv1.AdmissionRequest
	resource  match.Resource
	object    *unstructured.Unstructured
	hasStatus bool
	rules     []*policyv1alpha1.Rule
}

func (s *submission) judge(ctx context.Context) (decision, error) {
	if s.engine == nil {
		return s.decide(s.failed(judge.Failure{
			Component: judge.ComponentEngine, Reason: judge.ReasonUnavailable, Message: "there are no judges: " + s.noEngine,
		})), nil
	}
	// Preparing a manifest takes CPU time, so it counts against the share too.
	waiting, cancel := context.WithTimeout(ctx, maxWait)
	defer cancel()
	share := s.limits.acquire(waiting, shareOf(s.request))
	if share == nil {
		return tooMany(), nil
	}
	defer s.limits.release(share)

	input := judge.Input{Object: s.object.Object, HasStatusSubresource: s.hasStatus}
	for _, rule := range s.rules {
		input.Rules = append(input.Rules, judge.RuleFrom(rule))
	}
	prepared, err := s.engine.Prepare(ctx, input)
	if err != nil {
		return decision{}, err
	}
	// Known answers cost nothing.
	if !prepared.Free() && share.bucket.Wait(waiting) != nil {
		return tooMany(), nil
	}
	result := prepared.Judge(ctx)
	if !result.Cached {
		metrics.Judged(result.Verdicts)
	}
	return s.decide(result), nil
}

func (s *submission) failed(failure judge.Failure) judge.Result {
	var result judge.Result
	for _, rule := range s.rules {
		result.Verdicts = append(result.Verdicts, judge.Verdict{Rule: rule.Name, Outcome: judge.CouldNotJudge, Failure: failure})
	}
	return result
}

// finding is a rule that keeps a manifest out, or would.
type finding struct {
	rule    *policyv1alpha1.Rule
	verdict judge.Verdict
}

// decide turns verdicts, which are in the order of the rules, into an answer.
func (s *submission) decide(result judge.Result) decision {
	var violated, unreviewable, blocked, unjudged []finding
	mayBlock := !match.IsKubernetes(s.request.UserInfo.Username) && !match.NeededToRecover(s.resource, s.ownNamespace)
	for i, v := range result.Verdicts {
		f := finding{s.rules[i], v}
		switch {
		case v.Outcome.Complies():
		case v.Outcome == judge.Violated:
			violated = append(violated, f)
		case v.Outcome == judge.ManifestTooBig:
			return tooBig(v.Failure.Message)
		case mayBeProvoked(v.Failure):
			unreviewable = append(unreviewable, f)
		case blocksOnFailure(f.rule) && mayBlock:
			blocked = append(blocked, f)
		default:
			unjudged = append(unjudged, f)
		}
	}
	d := admit(metrics.AdmissionComplies)
	switch {
	case len(violated) > 0:
		d = decision{reason: metrics.AdmissionViolated, code: http.StatusForbidden}
	case len(unreviewable) > 0:
		d = decision{reason: metrics.AdmissionUnreviewable, code: http.StatusForbidden}
	case len(blocked) > 0:
		d = decision{reason: metrics.AdmissionBlocked, code: http.StatusServiceUnavailable}
	case len(unjudged) > 0:
		d = admit(metrics.AdmissionUnjudged)
		d.rules = names(unjudged)
		d.warnings = unjudgedWarnings(unjudged)
		if s.engine != nil && !isDryRun(s.request) {
			rules := make([]*policyv1alpha1.Rule, len(unjudged))
			for i, f := range unjudged {
				rules[i] = f.rule
			}
			s.unjudged(rules)
		}
	}
	if !d.allowed {
		d.rules = append(append(names(violated), names(unreviewable)...), names(blocked)...)
		d.message = s.denial(violated, unreviewable, blocked, result.Redacted)
	}
	return d
}

// mayBeProvoked reports whether the manifest's author can cause the failure. The
// decision model has already flagged the manifest then, so admitting it would be a way
// around the rules, whatever onJudgeFailure says.
func mayBeProvoked(f judge.Failure) bool {
	return f.Component == judge.ComponentLLM && (f.Reason == judge.ReasonRefused || f.Reason == judge.ReasonCutOff)
}

func names(findings []finding) []string {
	list := make([]string, len(findings))
	for i, f := range findings {
		list[i] = f.rule.Name
	}
	return list
}
