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

// Package judge decides whether a manifest complies with rules written in plain
// English. A decision model scores the manifest against every rule, and an LLM
// confirms or overturns the low scores and explains them.
//
// It knows nothing about admission requests or clusters. Which rules cover a
// manifest is decided by internal/match, and what to do with a violation, or with
// a manifest that couldn't be judged, by the caller.
package judge

import (
	"context"
	"errors"
	"time"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
)

// Rule is what the engine needs to know about a policy.
type Rule struct {
	// Name identifies the rule in results.
	Name string
	// Text is the policy in plain English.
	Text string
	// Threshold overrides the engine's threshold if it isn't nil.
	Threshold *float64
}

// RuleFrom converts a Rule resource. Its onJudgeFailure is for the caller to act
// on: the engine reports CouldNotJudge either way.
func RuleFrom(r *policyv1alpha1.Rule) Rule {
	rule := Rule{Name: r.Name, Text: r.Spec.Rule}
	if percent := r.Spec.ThresholdPercent; percent != nil {
		threshold := float64(*percent) / 100
		rule.Threshold = &threshold
	}
	return rule
}

// Input is a manifest and the rules that cover it.
type Input struct {
	// Object is the manifest. It isn't modified.
	Object map[string]any
	// HasStatusSubresource says that Kubernetes maintains the object's status, so
	// it is left out. Otherwise status is data users can write, and it is judged.
	HasStatusSubresource bool
	Rules                []Rule
}

// Outcome is what the engine found for one rule. The zero value is not an
// outcome, and only Complies says that the rule doesn't object to the manifest.
type Outcome string

const (
	// Passed means the score reached the threshold.
	Passed Outcome = "Passed"
	// Overturned means the score was too low but the LLM found no violation.
	Overturned Outcome = "Overturned"
	// Violated means the LLM confirmed the violation.
	Violated Outcome = "Violated"
	// CouldNotJudge means a judge failed. Failure says which one and why.
	CouldNotJudge Outcome = "CouldNotJudge"
	// ManifestTooBig means the manifest is too big to judge.
	ManifestTooBig Outcome = "ManifestTooBig"
	// RulesTooBig means the rules together are too big for one request. The
	// manifest isn't the cause.
	RulesTooBig Outcome = "RulesTooBig"
)

// Complies reports whether the manifest was judged to comply with the rule.
func (o Outcome) Complies() bool { return o == Passed || o == Overturned }

// Verdict is the outcome for one rule.
type Verdict struct {
	Rule    string
	Outcome Outcome
	// Score is the decision model's. It is valid only if Scored is true.
	Score     float64
	Scored    bool
	Threshold float64
	// Explanation is for the person who submitted the manifest. It is written by
	// the LLM, which reads untrusted input, unless a judge didn't answer or
	// ByClassifier is set. It may quote the manifest, so don't log it.
	Explanation string
	// ByClassifier says that a violation wasn't confirmed by an LLM, because the engine
	// judges without one.
	ByClassifier bool
	// Failure is set for CouldNotJudge, ManifestTooBig and RulesTooBig.
	Failure Failure
}

// Result holds one verdict per rule, in the order of Input.Rules.
type Result struct {
	Verdicts []Verdict
	// Cached says that the verdicts come from an earlier judgment.
	Cached bool
	// Redacted lists the fields whose values were hidden from the judges, or that
	// held such a value in a string, as paths without values: at most 100.
	Redacted []string
}

// Component names the part of the engine that failed.
type Component string

const (
	// ComponentDecisionModel is the model that scores every manifest.
	ComponentDecisionModel Component = "decision model"
	// ComponentLLM is the model that reviews low scores.
	ComponentLLM Component = "LLM"
	// ComponentSchemas is the source of CRD schemas. Without a schema, fields that
	// hold passwords can't be recognized, so nothing is sent.
	ComponentSchemas Component = "CRD schemas"
	// ComponentEngine is the engine itself.
	ComponentEngine Component = "engine"
)

// Reason says why a judge couldn't answer.
type Reason string

const (
	// ReasonTimeout means there was no answer in time.
	ReasonTimeout Reason = "Timeout"
	// ReasonUnavailable means the judge couldn't be reached, is overloaded, or doesn't
	// answer because the account has no credit.
	ReasonUnavailable Reason = "Unavailable"
	// ReasonRateLimited means the quota at the judge's provider is used up for the moment.
	ReasonRateLimited Reason = "RateLimited"
	// ReasonRejected means the judge didn't accept the request, because of a
	// wrong API key or model name for example.
	ReasonRejected Reason = "Rejected"
	// ReasonInvalidAnswer means the answer was malformed or lacked something.
	ReasonInvalidAnswer Reason = "InvalidAnswer"
	// ReasonCutOff means the answer reached the token limit. The manifest's content
	// may be the cause.
	ReasonCutOff Reason = "CutOff"
	// ReasonRefused means the judge declined to answer, or a content filter blocked
	// the request or the answer. The manifest's content may be the cause.
	ReasonRefused Reason = "Refused"
	// ReasonManifestTooBig goes with the outcome ManifestTooBig.
	ReasonManifestTooBig Reason = "ManifestTooBig"
	// ReasonRulesTooBig goes with the outcome RulesTooBig.
	ReasonRulesTooBig Reason = "RulesTooBig"
	// ReasonCanceled means the caller stopped waiting.
	ReasonCanceled Reason = "Canceled"
	// ReasonInternal means the engine failed.
	ReasonInternal Reason = "Internal"
)

// Failure says which judge couldn't answer and why.
type Failure struct {
	Component Component
	Reason    Reason
	Message   string
	// Interrupted says that the caller stopped waiting, or that the time for the judgment
	// as a whole ended after other manifests had used up some of it. Without it, a judge
	// that timed out had as much time as it is ever given.
	Interrupted bool
}

// Error is what a judge returns when it can't answer. Its message is logged, so it
// must not contain API keys or what the judge replied, which may repeat the
// manifest. The message of any other error from a judge is dropped.
type Error struct {
	Reason  Reason
	Message string
}

func (e *Error) Error() string { return e.Message }

// ErrTooLarge is returned by a judge when the request exceeds what the model
// accepts.
var ErrTooLarge = errors.New("the request is too big for the model")

// ErrNoKey is wrapped by the adapters' errors when the API key they need isn't set.
var ErrNoKey = errors.New("is not set")

// RuleText is a rule as the judges see it. IDs are R1, R2 and so on.
type RuleText struct {
	ID   string
	Text string
}

// Usage counts the tokens of one call.
type Usage struct {
	InputTokens  int
	OutputTokens int
}

// ScoreRequest asks for a score per rule.
type ScoreRequest struct {
	// Manifest is redacted YAML. It is untrusted: see Quote.
	Manifest string
	Rules    []RuleText
}

// ScoreResponse holds the scores by rule ID.
type ScoreResponse struct {
	// Scores are between 0 (certainly violates the rule) and 1 (certainly
	// complies). The engine checks that there is a valid one for every rule.
	Scores map[string]float64
	Usage  Usage
}

// DecisionModel scores a manifest against all rules in one request.
type DecisionModel interface {
	// Score returns ErrTooLarge or an *Error if it can't answer.
	Score(ctx context.Context, request ScoreRequest) (ScoreResponse, error)
	// ID changes with everything that affects the scores, such as the model and
	// the prompt. It must not contain API keys.
	ID() string
}

// ReviewRequest asks whether the manifest really violates the rules.
type ReviewRequest struct {
	// Manifest is redacted YAML. It is untrusted: see Quote.
	Manifest string
	// Fields describes the manifest's fields, one per line, as its CRD does. It
	// is empty for built-in kinds, and as untrusted as the manifest.
	Fields string
	Rules  []RuleText
}

// Review is the LLM's answer for one rule.
type Review struct {
	RuleID      string
	Violated    bool
	Explanation string
}

// ReviewResponse holds the reviews.
type ReviewResponse struct {
	// Reviews must contain every rule once. The engine checks it.
	Reviews []Review
	Usage   Usage
}

// LLM reviews the rules that scored below their threshold.
type LLM interface {
	// Review returns ErrTooLarge or an *Error if it can't answer.
	Review(ctx context.Context, request ReviewRequest) (ReviewResponse, error)
	// ID is like DecisionModel's.
	ID() string
}

// SchemaSource finds the schemas of custom resources.
type SchemaSource interface {
	// Schema returns nil without an error if no CRD defines the kind.
	Schema(ctx context.Context, kind schema.GroupVersionKind) (*apiextensionsv1.JSONSchemaProps, error)
}

// Resource identifies a manifest in logs.
type Resource struct {
	Group, Version, Kind string
	Namespace            string
	// Name is empty if the API server is still to generate it from GenerateName.
	Name, GenerateName string
}

// Overturn is a low score that the LLM found to be wrong.
type Overturn struct {
	Rule      string
	Resource  Resource
	Score     float64
	Threshold float64
	// Explanation is the LLM's. It may quote the manifest, so it isn't logged.
	Explanation string
}

// Call is one request to a judge. The adapter may have retried it.
type Call struct {
	Component Component
	Duration  time.Duration
	Usage     Usage
	// Err is nil if the judge answered. An answer can still turn out invalid.
	Err error
}

// Hooks let the caller keep metrics. They are optional, may be called
// concurrently, and must return quickly.
type Hooks struct {
	// Overturned is called for every overturn, which is also logged, without its
	// explanation. Verdicts from the cache don't repeat it.
	Overturned func(Overturn)
	// Called is called after every request to a judge.
	Called func(Call)
	// Failed is called for every rule that couldn't be judged, also because the
	// manifest or the rules are too big. It is also logged.
	Failed func(rule string, resource Resource, failure Failure)
}
