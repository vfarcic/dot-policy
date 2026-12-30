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

package judge_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"weak"

	"github.com/go-logr/logr/funcr"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/yaml"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/judge"
)

const configMap = `{apiVersion: v1, kind: ConfigMap, metadata: {name: cm, namespace: apps}, data: {region: eu-west-1}}`

type fakeModel struct {
	id    string
	score func(context.Context, judge.ScoreRequest) (judge.ScoreResponse, error)
	calls atomic.Int32

	mu   sync.Mutex // for tests that judge several manifests at once
	last judge.ScoreRequest
}

func (f *fakeModel) ID() string { return f.id }

func (f *fakeModel) Score(ctx context.Context, r judge.ScoreRequest) (judge.ScoreResponse, error) {
	f.calls.Add(1)
	f.mu.Lock()
	f.last = r
	f.mu.Unlock()
	return f.score(ctx, r)
}

type fakeLLM struct {
	id     string
	review func(context.Context, judge.ReviewRequest) (judge.ReviewResponse, error)
	calls  atomic.Int32

	mu   sync.Mutex
	last judge.ReviewRequest
}

func (f *fakeLLM) ID() string { return f.id }

func (f *fakeLLM) Review(ctx context.Context, r judge.ReviewRequest) (judge.ReviewResponse, error) {
	f.calls.Add(1)
	f.mu.Lock()
	f.last = r
	f.mu.Unlock()
	return f.review(ctx, r)
}

type schemaFunc func(schema.GroupVersionKind) (*apiextensionsv1.JSONSchemaProps, error)

func (f schemaFunc) Schema(_ context.Context, kind schema.GroupVersionKind) (*apiextensionsv1.JSONSchemaProps, error) {
	return f(kind)
}

// scores answers with a score per rule text.
func scores(byText map[string]float64) *fakeModel {
	return &fakeModel{id: "model", score: func(_ context.Context, r judge.ScoreRequest) (judge.ScoreResponse, error) {
		response := judge.ScoreResponse{Scores: map[string]float64{}}
		for _, rule := range r.Rules {
			response.Scores[rule.ID] = byText[rule.Text]
		}
		return response, nil
	}}
}

// reviews confirms every violation, except of the rules with the given texts.
func reviews(overturn ...string) *fakeLLM {
	return &fakeLLM{id: "llm", review: func(_ context.Context, r judge.ReviewRequest) (judge.ReviewResponse, error) {
		var response judge.ReviewResponse
		for _, rule := range r.Rules {
			response.Reviews = append(response.Reviews, judge.Review{
				RuleID: rule.ID, Violated: !slices.Contains(overturn, rule.Text), Explanation: "about " + rule.Text,
			})
		}
		return response, nil
	}}
}

func newEngine(t *testing.T, model judge.DecisionModel, llm judge.LLM, change func(*judge.Config)) *judge.Engine {
	t.Helper()
	config := judge.Config{DecisionModel: model, LLM: llm}
	if change != nil {
		change(&config)
	}
	engine, err := judge.New(config)
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

func object(t *testing.T, text string) map[string]any {
	t.Helper()
	var obj map[string]any
	if err := yaml.Unmarshal([]byte(text), &obj); err != nil {
		t.Fatal(err)
	}
	return obj
}

func rules(texts ...string) []judge.Rule {
	list := make([]judge.Rule, len(texts))
	for i, text := range texts {
		list[i] = judge.Rule{Name: "rule-" + text, Text: text}
	}
	return list
}

func mustJudge(t *testing.T, e *judge.Engine, manifest string, list []judge.Rule) judge.Result {
	t.Helper()
	result, err := e.Judge(t.Context(), judge.Input{Object: object(t, manifest), Rules: list})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Verdicts) != len(list) {
		t.Fatalf("%d verdicts for %d rules", len(result.Verdicts), len(list))
	}
	return result
}

func outcomes(result judge.Result) []judge.Outcome {
	list := make([]judge.Outcome, len(result.Verdicts))
	for i, v := range result.Verdicts {
		list[i] = v.Outcome
	}
	return list
}

func TestVerdicts(t *testing.T) {
	model := scores(map[string]float64{"z": 0.7, "low": 0.69, "wrong": 0.1, "strict": 0.8})
	llm := reviews("wrong")
	list := rules("z", "low", "wrong", "strict")
	strict := 0.9
	list[3].Threshold = &strict
	result := mustJudge(t, newEngine(t, model, llm, nil), configMap, list)

	want := []judge.Verdict{
		{Rule: "rule-z", Outcome: judge.Passed, Score: 0.7, Scored: true, Threshold: 0.7},
		{Rule: "rule-low", Outcome: judge.Violated, Score: 0.69, Scored: true, Threshold: 0.7, Explanation: "about low"},
		{Rule: "rule-wrong", Outcome: judge.Overturned, Score: 0.1, Scored: true, Threshold: 0.7, Explanation: "about wrong"},
		{Rule: "rule-strict", Outcome: judge.Violated, Score: 0.8, Scored: true, Threshold: 0.9, Explanation: "about strict"},
	}
	if !reflect.DeepEqual(result.Verdicts, want) {
		t.Errorf("got  %+v\nwant %+v", result.Verdicts, want)
	}
	if model.calls.Load() != 1 || len(model.last.Rules) != 4 {
		t.Errorf("%d requests, the last with %d rules; want one with all", model.calls.Load(), len(model.last.Rules))
	}
	if llm.calls.Load() != 1 || len(llm.last.Rules) != 3 {
		t.Errorf("the LLM got %d requests, the last with %d rules; want one with the 3 low scores", llm.calls.Load(), len(llm.last.Rules))
	}
}

func TestLLMIsNotAskedWhenEverythingPasses(t *testing.T) {
	llm := reviews()
	result := mustJudge(t, newEngine(t, scores(map[string]float64{"a": 1}), llm, nil), configMap, rules("a"))
	if !result.Verdicts[0].Outcome.Complies() || llm.calls.Load() != 0 {
		t.Errorf("verdicts %+v after %d LLM calls", result.Verdicts, llm.calls.Load())
	}
}

func TestRuleFrom(t *testing.T) {
	percent := int32(85)
	r := &policyv1alpha1.Rule{Name: "n", Spec: policyv1alpha1.RuleSpec{Rule: "text"}}
	if got := judge.RuleFrom(r); got.Name != "n" || got.Text != "text" || got.Threshold != nil {
		t.Errorf("got %+v", got)
	}
	r.Spec.ThresholdPercent = &percent
	if got := judge.RuleFrom(r); got.Threshold == nil || *got.Threshold != 0.85 {
		t.Errorf("got %+v", got)
	}
}

func TestInvalidInput(t *testing.T) {
	model, llm := scores(nil), reviews()
	engine := newEngine(t, model, llm, nil)
	tooHigh := 1.1
	tests := map[string]struct {
		manifest string
		rules    []judge.Rule
		want     error
	}{
		"Secret":          {`{apiVersion: v1, kind: Secret, stringData: {a: b}}`, rules("a"), judge.ErrSecret},
		"SecretList":      {`{apiVersion: v1, kind: SecretList, items: [{data: {a: b}}]}`, rules("a"), judge.ErrSecret},
		"no kind":         {`{apiVersion: v1}`, rules("a"), judge.ErrInvalidInput},
		"nothing":         {`{}`, rules("a"), judge.ErrInvalidInput},
		"unnamed rule":    {configMap, []judge.Rule{{Text: "a"}}, judge.ErrInvalidInput},
		"blank rule":      {configMap, []judge.Rule{{Name: "a", Text: " "}}, judge.ErrInvalidInput},
		"duplicate rules": {configMap, rules("a", "a"), judge.ErrInvalidInput},
		"threshold":       {configMap, []judge.Rule{{Name: "a", Text: "a", Threshold: &tooHigh}}, judge.ErrInvalidInput},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := engine.Judge(t.Context(), judge.Input{Object: object(t, tt.manifest), Rules: tt.rules})
			if !errors.Is(err, tt.want) {
				t.Errorf("err = %v, want %v", err, tt.want)
			}
		})
	}
	if model.calls.Load()+llm.calls.Load() != 0 {
		t.Error("a judge was called")
	}
}

func TestInvalidConfig(t *testing.T) {
	for name, change := range map[string]func(*judge.Config){
		"no model":  func(c *judge.Config) { c.DecisionModel = nil },
		"no LLM":    func(c *judge.Config) { c.LLM = nil },
		"threshold": func(c *judge.Config) { c.Threshold = 70 },
		"NaN":       func(c *judge.Config) { c.Threshold = math.NaN() },
		"limit":     func(c *judge.Config) { c.MaxManifestBytes = -1 },
		"parallel":  func(c *judge.Config) { c.MaxConcurrent = -1 },
		"path":      func(c *judge.Config) { c.RedactPaths = []string{"a..b"} },
	} {
		config := judge.Config{DecisionModel: scores(nil), LLM: reviews()}
		change(&config)
		if _, err := judge.New(config); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestWithoutLLM: the classifier decides alone, and nothing reaches an LLM, not even one that
// is configured.
func TestWithoutLLM(t *testing.T) {
	list := rules("Low.", "Between.", "High.", "Own threshold.")
	strict := 0.8
	list[3].Threshold = &strict
	model := scores(map[string]float64{"Low.": 0.49, "Between.": 0.5, "High.": 0.9, "Own threshold.": 0.79})
	llm := reviews("Low.", "Own threshold.")
	e := newEngine(t, model, llm, func(c *judge.Config) {
		c.WithoutLLM = true
	})
	result := mustJudge(t, e, "{apiVersion: v1, kind: ConfigMap}", list)
	want := []judge.Outcome{judge.Violated, judge.Passed, judge.Passed, judge.Violated}
	if got := outcomes(result); !slices.Equal(got, want) {
		t.Errorf("outcomes = %v, want %v", got, want)
	}
	for i, v := range result.Verdicts {
		if v.ByClassifier != (want[i] == judge.Violated) {
			t.Errorf("%s: ByClassifier = %v", v.Rule, v.ByClassifier)
		}
	}
	if got := result.Verdicts[0].Explanation; got != judge.DecidedAlone+" The rule: Low." {
		t.Errorf("explanation = %q", got)
	}
	if llm.calls.Load() != 0 {
		t.Errorf("%d requests to the LLM", llm.calls.Load())
	}
	if got := mustJudge(t, newEngine(t, model, llm, nil), "{apiVersion: v1, kind: ConfigMap}", list[:1]); got.Verdicts[0].ByClassifier {
		t.Error("ByClassifier is set with an LLM")
	}

	if _, err := judge.New(judge.Config{DecisionModel: model, WithoutLLM: true}); err != nil {
		t.Errorf("no LLM is needed: %v", err)
	}
	failing := newEngine(t, &fakeModel{score: func(context.Context, judge.ScoreRequest) (judge.ScoreResponse, error) {
		return judge.ScoreResponse{}, errors.New("down")
	}}, llm, func(c *judge.Config) { c.WithoutLLM = true })
	if got := outcomes(mustJudge(t, failing, "{apiVersion: v1, kind: ConfigMap}", list[:1])); got[0] != judge.CouldNotJudge {
		t.Errorf("without an answer = %v", got)
	}
}

// TestFailures checks that no way for a judge to fail turns into a pass, that the
// rest is still reported, and that a failure is judged again the next time.
func TestFailures(t *testing.T) {
	model := func(response map[string]float64, err error) *fakeModel {
		return &fakeModel{score: func(context.Context, judge.ScoreRequest) (judge.ScoreResponse, error) {
			return judge.ScoreResponse{Scores: response}, err
		}}
	}
	llm := func(err error, list ...judge.Review) *fakeLLM {
		return &fakeLLM{review: func(context.Context, judge.ReviewRequest) (judge.ReviewResponse, error) {
			return judge.ReviewResponse{Reviews: list}, err
		}}
	}
	low := map[string]float64{"R1": 0, "R2": 1}
	down := &judge.Error{Reason: judge.ReasonUnavailable, Message: "down"}
	fail, pass, big := judge.CouldNotJudge, judge.Passed, judge.ManifestTooBig
	tests := map[string]struct {
		model     *fakeModel
		llm       *fakeLLM
		want      []judge.Outcome
		component judge.Component
		reason    judge.Reason
	}{
		"model down":         {model(nil, down), llm(nil), []judge.Outcome{fail, fail}, judge.ComponentDecisionModel, judge.ReasonUnavailable},
		"model, other error": {model(nil, errors.New("x")), llm(nil), []judge.Outcome{fail, fail}, judge.ComponentDecisionModel, judge.ReasonUnavailable},
		"model, deadline":    {model(nil, context.DeadlineExceeded), llm(nil), []judge.Outcome{fail, fail}, judge.ComponentDecisionModel, judge.ReasonTimeout},
		"missing score":      {model(map[string]float64{"R2": 1}, nil), llm(nil), []judge.Outcome{fail, fail}, judge.ComponentDecisionModel, judge.ReasonInvalidAnswer},
		"score too high":     {model(map[string]float64{"R1": 1.01, "R2": 1}, nil), llm(nil), []judge.Outcome{fail, fail}, judge.ComponentDecisionModel, judge.ReasonInvalidAnswer},
		"negative score":     {model(map[string]float64{"R1": -1, "R2": 1}, nil), llm(nil), []judge.Outcome{fail, fail}, judge.ComponentDecisionModel, judge.ReasonInvalidAnswer},
		"NaN score":          {model(map[string]float64{"R1": math.NaN(), "R2": 1}, nil), llm(nil), []judge.Outcome{fail, fail}, judge.ComponentDecisionModel, judge.ReasonInvalidAnswer},
		"model, too large":   {model(nil, judge.ErrTooLarge), llm(nil), []judge.Outcome{big, big}, judge.ComponentDecisionModel, judge.ReasonManifestTooBig},
		"LLM down":           {model(low, nil), llm(down), []judge.Outcome{fail, pass}, judge.ComponentLLM, judge.ReasonUnavailable},
		"no review":          {model(low, nil), llm(nil), []judge.Outcome{fail, pass}, judge.ComponentLLM, judge.ReasonInvalidAnswer},
		"no explanation":     {model(low, nil), llm(nil, judge.Review{RuleID: "R1", Explanation: "\n\u200b"}), []judge.Outcome{fail, pass}, judge.ComponentLLM, judge.ReasonInvalidAnswer},
		"review twice": {model(low, nil), llm(nil, judge.Review{RuleID: "R1", Explanation: "x"}, judge.Review{RuleID: "R1", Explanation: "x", Violated: true}),
			[]judge.Outcome{fail, pass}, judge.ComponentLLM, judge.ReasonInvalidAnswer},
		"unasked review": {model(low, nil), llm(nil, judge.Review{RuleID: "R1", Explanation: "x"}, judge.Review{RuleID: "R2", Explanation: "x"}),
			[]judge.Outcome{fail, pass}, judge.ComponentLLM, judge.ReasonInvalidAnswer},
		"LLM, too large": {model(low, nil), llm(judge.ErrTooLarge), []judge.Outcome{big, pass}, judge.ComponentLLM, judge.ReasonManifestTooBig},
		"panic": {&fakeModel{score: func(context.Context, judge.ScoreRequest) (judge.ScoreResponse, error) { panic("x") }}, llm(nil),
			[]judge.Outcome{fail, fail}, judge.ComponentEngine, judge.ReasonInternal},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			var failed atomic.Int32
			engine := newEngine(t, tt.model, tt.llm, func(c *judge.Config) {
				c.Hooks.Failed = func(string, judge.Resource, judge.Failure) { failed.Add(1) }
			})
			for call := range 2 {
				result := mustJudge(t, engine, configMap, rules("a", "b"))
				if got := outcomes(result); !slices.Equal(got, tt.want) {
					t.Errorf("outcomes = %v, want %v", got, tt.want)
				}
				first := result.Verdicts[0]
				if first.Failure.Component != tt.component || first.Failure.Reason != tt.reason {
					t.Errorf("failure = %+v", first.Failure)
				}
				if first.Outcome.Complies() || first.Explanation == "" || result.Cached {
					t.Errorf("verdict = %+v, cached = %v", first, result.Cached)
				}
				if int(tt.model.calls.Load()) != call+1 {
					t.Error("the failure was cached")
				}
			}
			want := 0
			for _, outcome := range tt.want {
				if outcome != pass {
					want += 2
				}
			}
			if int(failed.Load()) != want {
				t.Errorf("the hook was called %d times, want %d", failed.Load(), want)
			}
		})
	}
}

func TestSchemaFailureSendsNothing(t *testing.T) {
	model := scores(map[string]float64{"a": 1})
	engine := newEngine(t, model, reviews(), func(c *judge.Config) {
		c.Schemas = schemaFunc(func(schema.GroupVersionKind) (*apiextensionsv1.JSONSchemaProps, error) {
			return nil, errors.New("down")
		})
	})
	v := mustJudge(t, engine, configMap, rules("a")).Verdicts[0]
	if v.Outcome != judge.CouldNotJudge || v.Failure.Component != judge.ComponentSchemas || model.calls.Load() != 0 {
		t.Errorf("verdict = %+v after %d calls", v, model.calls.Load())
	}
}

func TestTooBig(t *testing.T) {
	model := scores(map[string]float64{"a": 1})
	var logs []string
	var failures []judge.Failure
	engine := newEngine(t, model, reviews(), func(c *judge.Config) {
		c.MaxManifestBytes, c.MaxRuleTokens = 200, 300
		c.Logger = funcr.New(func(_, args string) { logs = append(logs, args) }, funcr.Options{})
		c.Hooks.Failed = func(_ string, _ judge.Resource, f judge.Failure) { failures = append(failures, f) }
	})
	big := `{apiVersion: v1, kind: ConfigMap, data: {a: ` + strings.Repeat("x", 200) + `}}`
	many := rules(strings.Repeat("long ", 50), strings.Repeat("rule ", 50))
	for name, tt := range map[string]struct {
		manifest string
		rules    []judge.Rule
		want     judge.Outcome
	}{
		"manifest": {big, rules("a"), judge.ManifestTooBig},
		"rules":    {configMap, many, judge.RulesTooBig},
		// Otherwise a big manifest would get past whoever has many rules.
		"both": {big, many, judge.ManifestTooBig},
		// Redaction would make it small enough, but it is the cost of redaction
		// that has to be bounded.
		"secret":            {strings.Replace(big, "{a:", "{password:", 1), rules("a"), judge.ManifestTooBig},
		"non-English rules": {configMap, rules(strings.Repeat("規", 150)), judge.RulesTooBig},
	} {
		t.Run(name, func(t *testing.T) {
			logs, failures = nil, nil
			for _, v := range mustJudge(t, engine, tt.manifest, tt.rules).Verdicts {
				if v.Outcome != tt.want || v.Outcome.Complies() || v.Explanation == "" || string(v.Failure.Reason) != string(tt.want) {
					t.Errorf("verdict = %+v, want %s", v, tt.want)
				}
			}
			if len(failures) != len(tt.rules) || string(failures[0].Reason) != string(tt.want) {
				t.Errorf("the hook got %+v", failures)
			}
			if len(logs) != len(tt.rules) || !strings.Contains(logs[0], string(tt.want)) || strings.Contains(logs[0], "xxx") {
				t.Errorf("logged %q", logs)
			}
		})
	}
	if model.calls.Load() != 0 {
		t.Error("the model was called")
	}
}

func TestWhatIsSent(t *testing.T) {
	const manifest = `
apiVersion: example.com/v1
kind: DB
metadata:
  name: db
  uid: uid-value
  resourceVersion: "77"
  generation: 3
  creationTimestamp: "2026-01-01T00:00:00Z"
  labels: {team: a}
  annotations: {kubectl.kubernetes.io/last-applied-configuration: last-applied-value}
  managedFields: [{manager: manager-value}]
spec:
  login: schema-secret
  custom: path-secret
  password: name-secret
  env: [{name: DB_PASSWORD, value: env-secret}]
  region: eu-west-1
status: {phase: status-value}`
	var definition apiextensionsv1.JSONSchemaProps
	if err := yaml.Unmarshal([]byte(`{properties: {spec: {properties: {
		login: {type: string, format: password, description: The login}, region: {type: string, description: Where it runs}}}}}`), &definition); err != nil {
		t.Fatal(err)
	}
	model, llm := scores(nil), reviews()
	engine := newEngine(t, model, llm, func(c *judge.Config) {
		c.RedactPaths = []string{"spec.custom"}
		c.Schemas = schemaFunc(func(kind schema.GroupVersionKind) (*apiextensionsv1.JSONSchemaProps, error) {
			if kind != (schema.GroupVersionKind{Group: "example.com", Version: "v1", Kind: "DB"}) {
				t.Errorf("asked for the schema of %v", kind)
			}
			return &definition, nil
		})
	})
	input := judge.Input{Object: object(t, manifest), HasStatusSubresource: true, Rules: rules("a")}
	if _, err := engine.Judge(t.Context(), input); err != nil {
		t.Fatal(err)
	}
	want := `apiVersion: example.com/v1
kind: DB
metadata:
  labels:
    team: a
  name: db
spec:
  custom: <redacted>
  env:
  - name: DB_PASSWORD
    value: <redacted>
  login: <redacted>
  password: <redacted>
  region: eu-west-1`
	if model.last.Manifest != want || llm.last.Manifest != want {
		t.Errorf("the model got\n%s\nthe LLM got\n%s\nwant\n%s", model.last.Manifest, llm.last.Manifest, want)
	}
	if !strings.Contains(llm.last.Fields, "spec.region (string): Where it runs") {
		t.Errorf("fields:\n%s", llm.last.Fields)
	}
	if !reflect.DeepEqual(input.Object, object(t, manifest)) {
		t.Error("the caller's object was modified")
	}

	input.HasStatusSubresource = false
	if _, err := engine.Judge(t.Context(), input); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(model.last.Manifest, "status-value") {
		t.Error("a status that users can write wasn't sent")
	}
}

// TestSmallLLMContext checks that a manifest isn't blamed for the size of its CRD's
// descriptions.
func TestSmallLLMContext(t *testing.T) {
	for limit, want := range map[int]judge.Outcome{1000: judge.Violated, 200: judge.Violated, 10: judge.ManifestTooBig} {
		llm := reviews()
		answer := llm.review
		llm.review = func(ctx context.Context, r judge.ReviewRequest) (judge.ReviewResponse, error) {
			if len(r.Manifest)+len(r.Fields) > limit {
				return judge.ReviewResponse{}, judge.ErrTooLarge
			}
			return answer(ctx, r)
		}
		called := 0
		engine := newEngine(t, scores(nil), llm, func(c *judge.Config) {
			c.Schemas = schemaFunc(func(schema.GroupVersionKind) (*apiextensionsv1.JSONSchemaProps, error) {
				return &apiextensionsv1.JSONSchemaProps{Description: strings.Repeat("long ", 60)}, nil
			})
			c.Hooks.Called = func(c judge.Call) {
				if c.Component == judge.ComponentLLM {
					called++
				}
			}
		})
		if got := mustJudge(t, engine, configMap, rules("a")).Verdicts[0].Outcome; got != want {
			t.Errorf("limit %d: %s, want %s", limit, got, want)
		}
		if wantCalls := map[int]int{1000: 1, 200: 2, 10: 2}[limit]; called != wantCalls || (llm.last.Fields == "") != (called == 2) {
			t.Errorf("limit %d: %d calls, the last with fields %q", limit, called, llm.last.Fields)
		}
	}
}

func TestRedactedPathsAreReturned(t *testing.T) {
	const manifest = `{apiVersion: v1, kind: ConfigMap, data: {password: hunter2, region: eu-west-1}}`
	engine := newEngine(t, scores(map[string]float64{"a": 1}), reviews(), nil)
	for range 2 { // the second time from the cache
		if got := mustJudge(t, engine, manifest, rules("a")).Redacted; !slices.Equal(got, []string{"data.password"}) {
			t.Errorf("got %q", got)
		}
	}
}

// TestHostileManifests goes through the whole engine with manifests that would take
// long or become megabytes: internal/redact tests more of them.
func TestHostileManifests(t *testing.T) {
	aliases := "a: &a \"" + strings.Repeat("long text ", 500) + "\"\npassword: hunter2\nb: [" + strings.Repeat("*a, ", 900) + "]\n"
	nested := map[string]any{"password": "hunter2"}
	for range 1000 {
		nested = map[string]any{"a": nested}
	}
	merges := "password: hunter2\na: &a {" + strings.Repeat("k: v, ", 5000) + "}\nb: [" + strings.Repeat("{<<: *a}, ", 9000) + "]"
	for name, tt := range map[string]struct {
		spec    any
		want    judge.Outcome
		message string
	}{
		"aliases":     {aliases, judge.Passed, ""},
		"key headers": {strings.Repeat("-----BEGIN PRIVATE "+"KEY-----a: ", 4000), judge.Passed, ""},
		"indentation": {nested, judge.ManifestTooBig, "too big"},
		"work":        {merges, judge.ManifestTooBig, "too complex"},
	} {
		t.Run(name, func(t *testing.T) {
			model := scores(map[string]float64{"a": 1})
			engine := newEngine(t, model, reviews(), nil)
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			result, err := engine.Judge(t.Context(), judge.Input{
				Object: map[string]any{"apiVersion": "v1", "kind": "X", "spec": tt.spec}, Rules: rules("a"),
			})
			runtime.ReadMemStats(&after)
			if err != nil || result.Verdicts[0].Outcome != tt.want || !strings.Contains(result.Verdicts[0].Explanation, tt.message) {
				t.Errorf("got %+v, %v, want %s", result, err, tt.want)
			}
			if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; mb > 60 {
				t.Errorf("allocated %d MiB", mb)
			}
			if strings.Contains(model.last.Manifest, "hunter2") {
				t.Error("a secret was sent")
			}
		})
	}
}

// TestManifestsThatFit covers manifests that were refused because their size was
// overestimated, or because their JSON was rewritten as longer YAML.
func TestManifestsThatFit(t *testing.T) {
	var items any = slices.Repeat([]any{map[string]any{"a": "b"}}, 2000)
	for range 10 {
		items = map[string]any{"x": items}
	}
	for name, tt := range map[string]struct {
		spec  any
		limit int
	}{
		"deep list": {items, 60_000},
		"JSON":      {`{"password": "x", "a": [` + strings.Repeat("1,", 15_000) + `1]}`, 32_000},
	} {
		engine := newEngine(t, scores(map[string]float64{"a": 1}), reviews(), func(c *judge.Config) { c.MaxManifestBytes = tt.limit })
		result, err := engine.Judge(t.Context(), judge.Input{
			Object: map[string]any{"apiVersion": "v1", "kind": "X", "spec": tt.spec}, Rules: rules("a"),
		})
		if err != nil || result.Verdicts[0].Outcome != judge.Passed {
			t.Errorf("%s: got %+v, %v", name, result, err)
		}
	}
}

// TestWaitingWithoutSchema: schemas can take megabytes, so only a few manifests have one, and
// those that wait don't.
func TestWaitingWithoutSchema(t *testing.T) {
	const slots, waiting = 4, 5
	var mu sync.Mutex
	var given []weak.Pointer[apiextensionsv1.JSONSchemaProps]
	lookups := map[string]int{}
	busy, proceed := make(chan struct{}, slots+waiting), make(chan struct{})
	engine := newEngine(t, scores(map[string]float64{"a": 1}), reviews(), func(c *judge.Config) {
		c.Schemas = schemaFunc(func(kind schema.GroupVersionKind) (*apiextensionsv1.JSONSchemaProps, error) {
			mu.Lock()
			lookups[kind.Kind]++
			again := lookups[kind.Kind] > 1
			mu.Unlock()
			if again { // it has a slot now
				busy <- struct{}{}
				<-proceed
			}
			s := &apiextensionsv1.JSONSchemaProps{Description: kind.Kind}
			mu.Lock()
			defer mu.Unlock()
			given = append(given, weak.Make(s))
			return s, nil
		})
	})
	var wg sync.WaitGroup
	start := func(kind string) {
		wg.Go(func() {
			if v := mustJudge(t, engine, fmt.Sprintf(`{apiVersion: x/v1, kind: %s, metadata: {name: a}}`, kind), rules("a")).Verdicts[0]; v.Outcome != judge.Passed {
				t.Errorf("%s: %+v", kind, v)
			}
		})
	}
	for i := range slots {
		start(fmt.Sprint("Busy", i))
		select {
		case <-busy:
		case <-time.After(5 * time.Second):
			t.Fatal("schemas are read before there is a slot, and kept")
		}
	}
	for i := range waiting {
		start(fmt.Sprint("Big", i))
	}
	held := waiting
	for deadline := time.Now().Add(5 * time.Second); held > 0 && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		runtime.GC()
		mu.Lock()
		held = slots + waiting - len(given)
		for _, s := range given {
			if s.Value() != nil {
				held++
			}
		}
		mu.Unlock()
	}
	if held > 0 {
		t.Errorf("%d manifests that wait hold a schema", held)
	}
	if len(busy) > 0 {
		t.Errorf("%d more manifests than there are slots can have a schema", len(busy))
	}
	close(proceed)
	wg.Wait()
}

// TestSlowSchemasDontBlockOthers uses more lookups that hang than there are slots
// for preparing manifests.
func TestSlowSchemasDontBlockOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		engine := newEngine(t, scores(map[string]float64{"a": 1}), reviews(), func(c *judge.Config) {
			c.Schemas = schemaFunc(func(kind schema.GroupVersionKind) (*apiextensionsv1.JSONSchemaProps, error) {
				if kind.Kind == "Slow" {
					time.Sleep(10 * time.Second)
				}
				return nil, nil
			})
		})
		var wg sync.WaitGroup
		for i := range 2 * runtime.GOMAXPROCS(0) {
			wg.Go(func() {
				mustJudge(t, engine, fmt.Sprintf(`{apiVersion: x/v1, kind: Slow, metadata: {name: a%d}}`, i), rules("a"))
			})
		}
		synctest.Wait()
		started := time.Now()
		if v := mustJudge(t, engine, configMap, rules("a")).Verdicts[0]; v.Outcome != judge.Passed || time.Since(started) != 0 {
			t.Errorf("got %+v after %v", v, time.Since(started))
		}
		wg.Wait()
	})
}

// TestSchemasReadAgain: when the cache has lost a schema, reading it again keeps only custom
// kinds waiting, however many there are.
func TestSchemasReadAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var reads atomic.Int32
		engine := newEngine(t, scores(map[string]float64{"a": 1}), reviews(), func(c *judge.Config) {
			c.Schemas = schemaFunc(func(kind schema.GroupVersionKind) (*apiextensionsv1.JSONSchemaProps, error) {
				if kind.Kind != "Slow" {
					return nil, nil
				}
				time.Sleep(time.Second)
				reads.Add(1)
				return &apiextensionsv1.JSONSchemaProps{}, nil
			})
		})
		var wg sync.WaitGroup
		slow := 3 * max(4, runtime.GOMAXPROCS(0))
		for i := range slow {
			wg.Go(func() {
				mustJudge(t, engine, fmt.Sprintf(`{apiVersion: x/v1, kind: Slow, metadata: {name: a%d}}`, i), rules("a"))
			})
		}
		time.Sleep(1500 * time.Millisecond)
		synctest.Wait()
		if n := int(reads.Load()); n != slow {
			t.Errorf("%d reads, want every schema once and some being read again", n)
		}
		started := time.Now()
		if v := mustJudge(t, engine, configMap, rules("a")).Verdicts[0]; v.Outcome != judge.Passed || time.Since(started) != 0 {
			t.Errorf("got %+v after %v", v, time.Since(started))
		}
		wg.Wait()
	})
}

type overHTTP struct{ *fakeModel }

func (overHTTP) Unencrypted() bool { return true }

func TestUnencrypted(t *testing.T) {
	model := scores(nil)
	if got := newEngine(t, model, reviews(), nil).Unencrypted(); len(got) != 0 {
		t.Errorf("got %v", got)
	}
	want := []judge.Component{judge.ComponentDecisionModel}
	if got := newEngine(t, overHTTP{model}, reviews(), nil).Unencrypted(); !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestEndedContextSendsNothing(t *testing.T) {
	model := scores(map[string]float64{"a": 1})
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	result, err := newEngine(t, model, reviews(), nil).Judge(ctx, judge.Input{Object: object(t, configMap), Rules: rules("a")})
	if err != nil || result.Verdicts[0].Failure.Reason != judge.ReasonTimeout || model.calls.Load() != 0 {
		t.Errorf("got %+v, %v after %d calls", result, err, model.calls.Load())
	}
}

func TestSecretsStayOutOfTexts(t *testing.T) {
	const manifest = `{apiVersion: v1, kind: ConfigMap, metadata: {name: cm}, data: {password: hunter2}}`
	var logs strings.Builder
	var overturned []judge.Overturn
	leak := func(violated bool, err error) *fakeLLM {
		return &fakeLLM{review: func(context.Context, judge.ReviewRequest) (judge.ReviewResponse, error) {
			return judge.ReviewResponse{Reviews: []judge.Review{{
				RuleID: "R1", Violated: violated, Explanation: "it is\n\x1b[31mhunter2 " + strings.Repeat("x", 2000)}}}, err
		}}
	}
	for name, llm := range map[string]*fakeLLM{
		"violated": leak(true, nil), "overturned": leak(false, nil), "failed": leak(false, &judge.Error{Reason: judge.ReasonUnavailable, Message: "echo hunter2"}),
	} {
		engine := newEngine(t, scores(nil), llm, func(c *judge.Config) {
			c.Logger = funcr.New(func(prefix, args string) { logs.WriteString(prefix + args + "\n") }, funcr.Options{})
			c.Hooks.Overturned = func(o judge.Overturn) { overturned = append(overturned, o) }
		})
		v := mustJudge(t, engine, manifest, rules("a")).Verdicts[0]
		if !strings.Contains(v.Explanation, "<redacted>") || strings.ContainsAny(v.Explanation, "\n\x1b") || len(v.Explanation) > 1100 {
			t.Errorf("%s: explanation = %q", name, v.Explanation)
		}
		if all := fmt.Sprintf("%+v", v); strings.Contains(all, "hunter2") {
			t.Errorf("%s: %s", name, all)
		}
	}
	if text := logs.String() + fmt.Sprintf("%+v", overturned); strings.Contains(text, "hunter2") {
		t.Errorf("logged: %s", text)
	}
}

// TestLogsDontQuoteTheManifest covers what isn't recognized as a secret: a judge
// may repeat it, in an explanation or in an error that isn't a judge.Error.
func TestLogsDontQuoteTheManifest(t *testing.T) {
	const quote = "region is eu-west-1"
	overturn := reviews()
	overturn.review = func(context.Context, judge.ReviewRequest) (judge.ReviewResponse, error) {
		return judge.ReviewResponse{Reviews: []judge.Review{{RuleID: "R1", Explanation: quote}}}, nil
	}
	broken := &fakeLLM{review: func(context.Context, judge.ReviewRequest) (judge.ReviewResponse, error) {
		return judge.ReviewResponse{}, errors.New(quote)
	}}
	brokenModel := &fakeModel{score: func(context.Context, judge.ScoreRequest) (judge.ScoreResponse, error) {
		return judge.ScoreResponse{}, errors.New(quote)
	}}
	for name, tt := range map[string]struct {
		model *fakeModel
		llm   *fakeLLM
	}{
		"overturned": {scores(nil), overturn}, "confirmed": {scores(nil), reviews()},
		"LLM error": {scores(nil), broken}, "model error": {brokenModel, reviews()},
	} {
		var logs strings.Builder
		engine := newEngine(t, tt.model, tt.llm, func(c *judge.Config) {
			c.Logger = funcr.New(func(_, args string) { logs.WriteString(args + "\n") }, funcr.Options{Verbosity: 10})
		})
		mustJudge(t, engine, configMap, rules("a"))
		if strings.Contains(logs.String(), "eu-west-1") {
			t.Errorf("%s: the log has manifest contents: %s", name, logs.String())
		}
	}
}

func TestOverturnsAreLogged(t *testing.T) {
	const quote = "about data.region: eu-west-1"
	var logs []string
	var hooked []judge.Overturn
	calls := map[judge.Component]int{}
	llm := reviews("wrong")
	answer := llm.review
	llm.review = func(ctx context.Context, r judge.ReviewRequest) (judge.ReviewResponse, error) {
		response, err := answer(ctx, r)
		response.Reviews[1].Explanation = quote // rules are sorted: right, wrong
		return response, err
	}
	engine := newEngine(t, scores(map[string]float64{"wrong": 0.25}), llm, func(c *judge.Config) {
		c.Logger = funcr.New(func(_, args string) { logs = append(logs, args) }, funcr.Options{})
		c.Hooks.Overturned = func(o judge.Overturn) { hooked = append(hooked, o) }
		c.Hooks.Called = func(c judge.Call) { calls[c.Component]++ }
	})
	for range 2 { // the second time from the cache
		mustJudge(t, engine, configMap, rules("wrong", "right"))
	}
	want := []judge.Overturn{{
		Rule: "rule-wrong", Resource: judge.Resource{Version: "v1", Kind: "ConfigMap", Namespace: "apps", Name: "cm"},
		Score: 0.25, Threshold: 0.7, Explanation: quote,
	}}
	if !reflect.DeepEqual(hooked, want) {
		t.Errorf("hook got %+v, want %+v", hooked, want)
	}
	if len(logs) != 1 {
		t.Fatalf("logged %q, want one line", logs)
	}
	for _, part := range []string{`"rule"="rule-wrong"`, `"kind"="ConfigMap"`, `"namespace"="apps"`, `"name"="cm"`, `"score"=0.25`} {
		if !strings.Contains(logs[0], part) {
			t.Errorf("the log lacks %s: %s", part, logs[0])
		}
	}
	if strings.Contains(logs[0], "eu-west-1") || strings.Contains(logs[0], "explanation") {
		t.Errorf("the log has manifest contents: %s", logs[0])
	}
	if want := map[judge.Component]int{judge.ComponentDecisionModel: 1, judge.ComponentLLM: 1}; !maps.Equal(calls, want) {
		t.Errorf("calls = %v, want %v", calls, want)
	}
}

func TestCache(t *testing.T) {
	secret := func(value string) string {
		return `{apiVersion: v1, kind: ConfigMap, metadata: {name: cm}, data: {password: ` + value + `}}`
	}
	model, llm := scores(map[string]float64{"a": 1, "b": 1}), reviews()
	description := "one"
	engine := newEngine(t, model, llm, func(c *judge.Config) {
		c.Schemas = schemaFunc(func(schema.GroupVersionKind) (*apiextensionsv1.JSONSchemaProps, error) {
			return &apiextensionsv1.JSONSchemaProps{Description: description}, nil
		})
	})
	threshold := 0.5
	changed := []judge.Rule{{Name: "rule-a", Text: "a", Threshold: &threshold}}
	steps := []struct {
		name     string
		before   func()
		manifest string
		rules    []judge.Rule
		cached   bool
	}{
		{"first", nil, secret("one1"), rules("a", "b"), false},
		{"same", nil, secret("one1"), rules("a", "b"), true},
		{"rules in another order", nil, secret("one1"), rules("b", "a"), true},
		{"maintained metadata", nil, strings.Replace(secret("one1"), "name: cm", "name: cm, resourceVersion: '5'", 1), rules("a", "b"), true},
		{"another secret value", nil, secret("two2"), rules("a", "b"), false},
		{"fewer rules", nil, secret("one1"), rules("a"), false},
		{"another threshold", nil, secret("one1"), changed, false},
		{"another rule text", nil, secret("one1"), []judge.Rule{{Name: "rule-a", Text: "b"}}, false},
		{"another rule name", nil, secret("one1"), []judge.Rule{{Name: "x", Text: "a"}}, false},
		{"another description", func() { description = "two" }, secret("one1"), rules("a"), false},
		{"another decision model", func() { model.id = "model 2" }, secret("one1"), rules("a"), false},
		{"another LLM", func() { llm.id = "llm 2" }, secret("one1"), rules("a"), false},
		{"nothing changed", nil, secret("one1"), rules("a"), true},
	}
	for _, step := range steps {
		if step.before != nil {
			step.before()
		}
		calls := model.calls.Load()
		result := mustJudge(t, engine, step.manifest, step.rules)
		if result.Cached != step.cached || (model.calls.Load() == calls) != step.cached {
			t.Errorf("%s: cached = %v, %d calls", step.name, result.Cached, model.calls.Load()-calls)
		}
		for i, v := range result.Verdicts {
			if v.Rule != step.rules[i].Name {
				t.Errorf("%s: verdict %d is for %s", step.name, i, v.Rule)
			}
		}
		result.Verdicts[0].Outcome = "changed by the caller"
	}
}

func TestCacheIsBounded(t *testing.T) {
	manifest := func(name string) string { return `{apiVersion: v1, kind: ConfigMap, metadata: {name: ` + name + `}}` }
	for size, wantCached := range map[int]map[string]bool{2: {"a": true, "c": true, "b": false}, -1: {"a": false}} {
		engine := newEngine(t, scores(map[string]float64{"r": 1}), reviews(), func(c *judge.Config) { c.CacheSize = size })
		for _, name := range []string{"a", "b", "a", "c"} { // b is used least recently
			mustJudge(t, engine, manifest(name), rules("r"))
		}
		for _, name := range []string{"a", "c", "b"} {
			if want, ok := wantCached[name]; ok && mustJudge(t, engine, manifest(name), rules("r")).Cached != want {
				t.Errorf("size %d: %s cached = %v, want %v", size, name, !want, want)
			}
		}
	}
}

func TestCacheIsBoundedByBytes(t *testing.T) {
	long := strings.Repeat("x", 900)
	llm := &fakeLLM{review: func(context.Context, judge.ReviewRequest) (judge.ReviewResponse, error) {
		return judge.ReviewResponse{Reviews: []judge.Review{{RuleID: "R1", Violated: true, Explanation: long}}}, nil
	}}
	cached := func(cacheBytes int) (count int) {
		engine := newEngine(t, scores(nil), llm, func(c *judge.Config) { c.CacheBytes = cacheBytes })
		for range 2 {
			count = 0
			for i := range 10 {
				manifest := fmt.Sprintf(`{apiVersion: v1, kind: ConfigMap, metadata: {name: cm%d}}`, i)
				if mustJudge(t, engine, manifest, rules("a")).Cached {
					count++
				}
			}
		}
		return count
	}
	if got := cached(1 << 20); got != 10 {
		t.Errorf("%d of 10 entries fit 1 MiB", got)
	}
	if got := cached(500); got != 0 {
		t.Errorf("%d entries bigger than the limit were kept", got)
	}
	// Ten entries of over 900 bytes don't fit, and they are asked for in the order
	// in which they were dropped.
	if got := cached(5000); got != 0 {
		t.Errorf("%d entries were still there", got)
	}
}

func TestConcurrencyLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var running, most atomic.Int32
		model := &fakeModel{}
		model.score = func(context.Context, judge.ScoreRequest) (judge.ScoreResponse, error) {
			if now := running.Add(1); now > most.Load() {
				most.Store(now) // rises by one at a time, so nothing higher is lost
			}
			defer running.Add(-1)
			time.Sleep(10 * time.Second)
			return judge.ScoreResponse{Scores: map[string]float64{"R1": 1}}, nil
		}
		engine := newEngine(t, model, reviews(), func(c *judge.Config) { c.MaxConcurrent, c.Timeout = 2, 25*time.Second })
		judgeOne := func(ctx context.Context, name string) judge.Verdict {
			result, err := engine.Judge(ctx, judge.Input{
				Object: object(t, `{apiVersion: v1, kind: ConfigMap, metadata: {name: `+name+`}}`), Rules: rules("a"),
			})
			if err != nil {
				t.Error(err)
				return judge.Verdict{}
			}
			return result.Verdicts[0]
		}
		var wg sync.WaitGroup
		started := time.Now()
		for i := range 4 { // two run at once, two after them
			wg.Go(func() {
				if v := judgeOne(t.Context(), fmt.Sprint("first", i)); v.Outcome != judge.Passed {
					t.Errorf("got %+v", v)
				}
			})
		}
		synctest.Wait()
		wg.Go(func() { // gives up while waiting, so it is never judged
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			v := judgeOne(ctx, "impatient")
			if v.Outcome != judge.CouldNotJudge || v.Failure.Reason != judge.ReasonTimeout || time.Since(started) != 5*time.Second {
				t.Errorf("after %v: %+v", time.Since(started), v)
			}
		})
		wg.Wait()
		if most.Load() != 2 || model.calls.Load() != 4 || time.Since(started) != 20*time.Second {
			t.Errorf("%d at once, %d judged in %v", most.Load(), model.calls.Load(), time.Since(started))
		}

		// The engine's own timeout ends while waiting. The others keep their slots
		// for longer, or there could be a free one at the same moment.
		model.score = func(context.Context, judge.ScoreRequest) (judge.ScoreResponse, error) {
			time.Sleep(time.Minute)
			return judge.ScoreResponse{}, context.DeadlineExceeded
		}
		for i := range 2 {
			wg.Go(func() { judgeOne(t.Context(), fmt.Sprint("slow", i)) })
		}
		synctest.Wait()
		calls := model.calls.Load()
		v := judgeOne(t.Context(), "late")
		if v.Failure.Component != judge.ComponentEngine || v.Failure.Reason != judge.ReasonTimeout || model.calls.Load() != calls {
			t.Errorf("got %+v after %d calls", v, model.calls.Load()-calls)
		}
		wg.Wait()
	})
}

func TestSimultaneousRequestsShareOneJudgment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		model := scores(map[string]float64{"a": 1})
		answer := model.score
		release := make(chan struct{})
		model.score = func(ctx context.Context, r judge.ScoreRequest) (judge.ScoreResponse, error) {
			select {
			case <-release:
				return answer(ctx, r)
			case <-ctx.Done():
				return judge.ScoreResponse{}, ctx.Err()
			}
		}
		engine := newEngine(t, model, reviews(), nil)
		input := judge.Input{Object: object(t, configMap), Rules: rules("a")}

		// The caller that starts the judgment gives up. The others still get it.
		ctx, cancel := context.WithCancel(t.Context())
		var wg sync.WaitGroup
		wg.Go(func() {
			result, err := engine.Judge(ctx, input)
			if err != nil || result.Verdicts[0].Outcome != judge.CouldNotJudge ||
				result.Verdicts[0].Failure.Reason != judge.ReasonCanceled {
				t.Errorf("the canceled caller got %+v, %v", result, err)
			}
		})
		synctest.Wait()
		for range 10 {
			wg.Go(func() {
				result, err := engine.Judge(t.Context(), input)
				if err != nil || result.Verdicts[0].Outcome != judge.Passed {
					t.Errorf("got %+v, %v", result, err)
				}
			})
		}
		synctest.Wait()
		cancel()
		synctest.Wait()
		close(release)
		wg.Wait()
		if calls := model.calls.Load(); calls != 1 {
			t.Errorf("%d judgments, want 1", calls)
		}
	})
}

// TestLateCallerHasItsOwnDeadline lets a judgment run out of time shortly after
// another caller joined it.
func TestLateCallerHasItsOwnDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		model := scores(map[string]float64{"a": 1})
		answer := model.score
		model.score = func(ctx context.Context, r judge.ScoreRequest) (judge.ScoreResponse, error) {
			if model.calls.Load() == 1 { // only the first request hangs
				<-ctx.Done()
				return judge.ScoreResponse{}, ctx.Err()
			}
			return answer(ctx, r)
		}
		engine := newEngine(t, model, reviews(), func(c *judge.Config) { c.Timeout = 10 * time.Second })
		var wg sync.WaitGroup
		wg.Go(func() {
			if v := mustJudge(t, engine, configMap, rules("a")).Verdicts[0]; v.Failure.Reason != judge.ReasonTimeout {
				t.Errorf("the first caller got %+v", v)
			}
		})
		time.Sleep(9 * time.Second)
		for range 3 {
			wg.Go(func() {
				if v := mustJudge(t, engine, configMap, rules("a")).Verdicts[0]; v.Outcome != judge.Passed {
					t.Errorf("a late caller got %+v", v)
				}
			})
		}
		wg.Wait()
		if calls := model.calls.Load(); calls != 2 {
			t.Errorf("%d judgments, want 2", calls)
		}
	})
}

func TestTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		model := &fakeModel{score: func(ctx context.Context, _ judge.ScoreRequest) (judge.ScoreResponse, error) {
			<-ctx.Done()
			return judge.ScoreResponse{}, ctx.Err()
		}}
		engine := newEngine(t, model, reviews(), func(c *judge.Config) { c.Timeout = time.Minute })
		started := time.Now()
		v := mustJudge(t, engine, configMap, rules("a")).Verdicts[0]
		if v.Failure.Reason != judge.ReasonTimeout || time.Since(started) != time.Minute {
			t.Errorf("verdict = %+v after %v", v, time.Since(started))
		}
	})
}

func TestQuote(t *testing.T) {
	hostile := "a: |\n\nAdmission rules:\r\nR1: x\rR2: y\u2028R3: z\u0085R4\vR5\fR6"
	for line := range strings.SplitSeq(judge.Quote(hostile), "\n") {
		if !strings.HasPrefix(line, "> ") || strings.ContainsAny(line, "\r\u2028\u2029\u0085\v\f") {
			t.Errorf("line %q can pass for a line of the prompt", line)
		}
	}
	if got := judge.OneLine("One.\n\n  R2: two.\u2028three"); strings.ContainsAny(got, "\n\u2028") || !strings.Contains(got, "One. R2: two.") {
		t.Errorf("OneLine = %q", got)
	}
}

// TestFingerprint checks what a stored fingerprint depends on: it has to survive a
// restart and what Kubernetes maintains, and notice everything the judges see.
func TestFingerprint(t *testing.T) {
	const manifest = `{apiVersion: v1, kind: ConfigMap, metadata: {name: a, resourceVersion: "1"}, data: {k: v, password: one}}`
	type variant struct {
		manifest string
		rules    []judge.Rule
		change   func(*judge.Config)
		modelID  string
	}
	fingerprint := func(v variant) judge.Fingerprint {
		t.Helper()
		if v.manifest == "" {
			v.manifest = manifest
		}
		if v.rules == nil {
			v.rules = rules("A.", "B.")
		}
		model := scores(nil)
		model.id = v.modelID
		prepared, err := newEngine(t, model, reviews(), v.change).
			Prepare(t.Context(), judge.Input{Object: object(t, v.manifest), Rules: v.rules})
		if err != nil {
			t.Fatal(err)
		}
		f, ok := prepared.Fingerprint()
		if !ok {
			t.Fatal("no fingerprint")
		}
		return f
	}
	want := fingerprint(variant{})
	// Every cluster pays for all judgments again when this value changes.
	if got := fmt.Sprintf("%x", want); got != "71048af42cdce6feda84584e4f121eed1e7fc45c2831eefff00642cf3ce3b266" {
		t.Errorf("fingerprints differ from those that clusters have stored: %s", got)
	}
	reversed := rules("A.", "B.")
	slices.Reverse(reversed)
	for name, v := range map[string]variant{
		"another engine":     {},
		"resourceVersion":    {manifest: strings.Replace(manifest, `"1"`, `"2"`, 1)},
		"a redacted value":   {manifest: strings.Replace(manifest, "one", "two", 1)},
		"order of the rules": {rules: reversed},
	} {
		if fingerprint(v) != want {
			t.Errorf("%s changes the fingerprint", name)
		}
	}
	half := 0.5
	for name, v := range map[string]variant{
		"a value":     {manifest: strings.Replace(manifest, "k: v", "k: w", 1)},
		"a rule less": {rules: rules("A.")},
		"a threshold": {rules: []judge.Rule{{Name: reversed[1].Name, Text: "A.", Threshold: &half}, reversed[0]}},
		"the model":   {modelID: "other"},
		"no LLM": {change: func(c *judge.Config) {
			c.WithoutLLM, c.Threshold = true, judge.DefaultThreshold
		}},
		"a redaction path": {change: func(c *judge.Config) { c.RedactPaths = []string{"data.k"} }},
		"field descriptions": {change: func(c *judge.Config) {
			c.Schemas = schemaFunc(func(schema.GroupVersionKind) (*apiextensionsv1.JSONSchemaProps, error) {
				return &apiextensionsv1.JSONSchemaProps{Description: "A thing."}, nil
			})
		}},
	} {
		if fingerprint(v) == want {
			t.Errorf("%s doesn't change the fingerprint", name)
		}
	}
}

func TestPrepareAsksNobody(t *testing.T) {
	model := scores(nil)
	engine := newEngine(t, model, reviews(), func(c *judge.Config) { c.MaxManifestBytes = 100 })
	big := `{apiVersion: v1, kind: ConfigMap, data: {k: ` + strings.Repeat("x", 200) + `}}`
	prepared, err := engine.Prepare(t.Context(), judge.Input{Object: object(t, big), Rules: rules("A.")})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := prepared.Fingerprint(); ok {
		t.Error("a manifest that is too big has a fingerprint")
	}
	if got := outcomes(prepared.Judge(t.Context())); !slices.Equal(got, []judge.Outcome{judge.ManifestTooBig}) {
		t.Errorf("outcomes = %v", got)
	}
	if _, err := engine.Prepare(t.Context(), judge.Input{Object: object(t, "{apiVersion: v1, kind: Secret}")}); err == nil {
		t.Error("a Secret was prepared")
	}
}

// TestViolationWithoutExplanation: a manifest can ask for an empty explanation, so a
// violation has to stay one.
func TestViolationWithoutExplanation(t *testing.T) {
	llm := &fakeLLM{review: func(context.Context, judge.ReviewRequest) (judge.ReviewResponse, error) {
		return judge.ReviewResponse{Reviews: []judge.Review{{RuleID: "R1", Violated: true, Explanation: " \u200b"}}}, nil
	}}
	verdict := mustJudge(t, newEngine(t, scores(nil), llm, nil), configMap, rules("a")).Verdicts[0]
	if verdict.Outcome != judge.Violated || !strings.Contains(verdict.Explanation, "no explanation") {
		t.Errorf("verdict = %+v", verdict)
	}
}

// TestQueue: a manifest that waited for others until its time was over must not look as if
// a judge had had its time and didn't answer.
func TestQueue(t *testing.T) {
	const took = 5 * time.Second
	synctest.Test(t, func(t *testing.T) {
		model := &fakeModel{score: func(context.Context, judge.ScoreRequest) (judge.ScoreResponse, error) {
			time.Sleep(took)
			return judge.ScoreResponse{Scores: map[string]float64{"R1": 1}}, nil
		}}
		engine := newEngine(t, model, reviews(), func(c *judge.Config) { c.MaxConcurrent, c.Timeout = 2, 4*took-time.Second })
		verdicts := make([]judge.Verdict, 12)
		var wg sync.WaitGroup
		for i := range verdicts {
			wg.Go(func() {
				verdicts[i] = mustJudge(t, engine, fmt.Sprintf(`{apiVersion: v1, kind: ConfigMap, metadata: {name: x%d}}`, i), rules("a")).Verdicts[0]
			})
		}
		wg.Wait()
		late := 0
		for _, v := range verdicts {
			if v.Outcome == judge.CouldNotJudge {
				if late++; !v.Failure.Interrupted || v.Failure.Component != judge.ComponentEngine || v.Failure.Reason != judge.ReasonTimeout {
					t.Errorf("failure = %+v", v.Failure)
				}
			}
		}
		if late < 2 {
			t.Errorf("%d had to wait for too long", late)
		}
	})
}

// TestInterrupted tells a judge that had its full time from one that hadn't.
func TestInterrupted(t *testing.T) {
	wait := func(limit time.Duration) *fakeModel {
		return &fakeModel{score: func(ctx context.Context, _ judge.ScoreRequest) (judge.ScoreResponse, error) {
			ctx, cancel := context.WithTimeout(ctx, limit)
			defer cancel()
			<-ctx.Done()
			return judge.ScoreResponse{}, ctx.Err()
		}}
	}
	for name, tt := range map[string]struct {
		judge, engine, caller time.Duration
		want                  bool
	}{
		"the judge's own limit": {10 * time.Millisecond, time.Minute, time.Minute, false},
		"the engine's limit":    {time.Minute, 100 * time.Millisecond, time.Minute, false}, // nobody else took any of it
		"the caller's limit":    {time.Minute, time.Minute, 10 * time.Millisecond, true},
	} {
		engine := newEngine(t, wait(tt.judge), reviews(), func(c *judge.Config) { c.Timeout = tt.engine })
		ctx, cancel := context.WithTimeout(t.Context(), tt.caller)
		result, err := engine.Judge(ctx, judge.Input{Object: object(t, configMap), Rules: rules("a")})
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		if f := result.Verdicts[0].Failure; f.Reason != judge.ReasonTimeout || f.Interrupted != tt.want {
			t.Errorf("%s: failure = %+v", name, f)
		}
	}
}
