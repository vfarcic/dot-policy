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

package main

import (
	"io"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/vfarcic/dot-policy/internal/match"
)

const (
	folder = "../../../research/2026-12-cluster"

	usOnly        = "aws-us-only"
	decisionModel = "decision_model"
	half          = "1/2"
)

func loadAll(t *testing.T) *data {
	t.Helper()
	d, err := load(t.Context(), folder, "")
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// TestData checks what the milestone asks for, and that every rule can be measured.
func TestData(t *testing.T) {
	d := loadAll(t)
	published := 0
	for i := range d.rules {
		rule := &d.rules[i]
		if origin(rule) == originPublished {
			published++
			if rule.Annotations["license"] == "" {
				t.Errorf("%s: no license", rule.Name)
			}
		}
		violations, valid := 0, 0
		for _, c := range d.cases {
			if !match.Covers(rule.Spec.Match, c.resource, nil) {
				// Those of the first experiment are for every manifest.
				if c.Labels[rule.Name] != "" && origin(rule) != originFirst {
					t.Errorf("%s has a label for %s, which doesn't cover it", c.ID, rule.Name)
				}
				continue
			}
			switch c.expected(rule.Name) {
			case labelDeny:
				violations++
			case labelAllow:
				valid++
			}
		}
		if violations == 0 || valid == 0 {
			t.Errorf("%s: %d violations and %d valid manifests", rule.Name, violations, valid)
		}
	}
	if len(d.rules) < 30 || published < 10 {
		t.Errorf("%d rules, %d of them published", len(d.rules), published)
	}
}

func TestScenarios(t *testing.T) {
	d := loadAll(t)
	for _, s := range scenarios {
		rules := d.rulesOf(s)
		if s.name == "six" && len(rules) != 6 || s.name != "six" && len(rules) != len(d.rules) {
			t.Errorf("%s has %d rules", s.name, len(rules))
		}
		for _, c := range d.casesOf(s) {
			if s.everywhere && len(covering(rules, c)) != len(rules) {
				t.Errorf("%s: not every rule covers %s", s.name, c.ID)
			}
		}
	}
	for _, list := range []string{"", "seven", "six:0", "six:x", "audit:2", "six,six"} {
		if _, err := parseScenarios(list); err == nil {
			t.Errorf("%q was accepted", list)
		}
	}
	if err := d.plan(options{scenarios: "six:2", maxCalls: 229}, io.Discard); err == nil {
		t.Error("the limit on calls doesn't count")
	}
	if err := d.plan(options{scenarios: "six:2", maxCalls: 1000}, io.Discard); err != nil {
		t.Error(err)
	}
}

func TestObjectsForAudit(t *testing.T) {
	d := loadAll(t)
	objects, skipped := d.created(d.rulesOf(scenarios[len(scenarios)-1]))
	if len(objects)+skipped != len(d.cases) || len(objects) < 100 {
		t.Errorf("%d objects, %d skipped, %d manifests", len(objects), skipped, len(d.cases))
	}
	for name, c := range objects {
		if name.kind == "Pod" || c.resource.Namespaced != (name.namespace != "") {
			t.Errorf("%+v for %s", name, c.ID)
		}
	}
}

func TestParse(t *testing.T) {
	message := `admission webhook "enforce.policy.devopstoolkit.ai" denied the request: ` +
		`dot-policy rejected it because it violates 7 rules.
Rule "a": No Rule "x": may count.
Explanation, written by a model: It does.
Rule "b": Text…
The classifier decided alone.
It isn't admitted because of 5 more rules either: c, d, e, long-na….
To fix it, change the manifest.`
	if !isRejection(message) {
		t.Error("the rejection isn't recognized")
	}
	got := parse(message, []string{
		`dot-policy: violates rule "w" (not enforced). A model explains: It does.`,
		`dot-policy: rule "w", continued: More.`,
		`dot-policy: violates 3 more rules (not enforced)`,
		`dot-policy: admitted without being judged by rule "u", which it may violate. Reason: x`,
		`dot-policy: admitted without being judged by 2 more rules`,
		`metadata.finalizers: something else`,
	})
	want := answer{
		Rejected: []string{"a", "b", "c", "d", "e"}, Warned: []string{"w"}, Unjudged: []string{"u"}, Unnamed: 2 + 3 + 2,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	for _, other := range []string{
		`Deployment.apps "x" is invalid: spec.replicas: Invalid value`,
		`admission webhook "other" denied the request: no`,
		`failed calling webhook "enforce.policy.devopstoolkit.ai": timeout`,
	} {
		if isRejection(other) {
			t.Errorf("a violation: %s", other)
		}
	}
}

func TestScore(t *testing.T) {
	d := loadAll(t)
	s := newScorer(d)
	yes, no := map[string]float64{usOnly: 0.6, "db-encrypted": 0.9}, map[string]float64{usOnly: 0.1}
	score := s.score([]record{
		// Violates aws-us-only
		{Scenario: "x", Run: 1, ID: "a-s3-bucket-nonus", Covered: []string{usOnly, "db-encrypted"}, Milliseconds: 100,
			Calls: []call{{Component: decisionModel, Scores: yes}, {Component: "llm"}}},
		{ID: "a-sqs-nonus", Covered: []string{usOnly}, Rejected: []string{usOnly}, Milliseconds: 10,
			Calls: []call{{Component: decisionModel, Scores: no}}},
		// Clean, except for a rule that isn't meant for it
		{ID: "a-s3-bucket-us", Covered: []string{usOnly, "probes"}, Rejected: []string{"probes"},
			Milliseconds: 20, Calls: []call{{Component: decisionModel}}},
		// Clean and wrongly rejected, with more rules than the message names
		{ID: "a-sqs-us", Covered: []string{usOnly}, Rejected: []string{usOnly}, Unnamed: 1},
		// Ambiguous
		{ID: "b-govcloud", Covered: []string{usOnly}, Unjudged: []string{usOnly}},
		{ID: "f-hpa", Milliseconds: 5},
		{ID: "k-service-ok", Error: "timeout"},
	})
	for name, check := range map[string]struct {
		got  Fraction
		want string
	}{
		"violating admitted":         {score.ViolatingAdmitted, half},
		"clean blocked":              {score.CleanBlocked, half},
		"missed":                     {score.All.Missed, half},
		"rejected":                   {score.All.Rejected, "0/2"},
		"first rules":                {score.ByOrigin[originFirst].Missed, half},
		"out of scope":               {score.OutOfScope, "1/1"},
		"decision model alone, 0.5":  {score.JevAt05.ViolatingAdmitted, half},
		"decision model alone, 0.7":  {score.JevAt07.ViolatingAdmitted, "0/2"},
		"decision model, valid, 0.7": {score.JevAt07.Pairs.Rejected, "0/1"},
	} {
		if check.got.String() != check.want {
			t.Errorf("%s: %s %v, want %s", name, check.got, check.got.Which, check.want)
		}
	}
	if score.Covered != 5 || score.Uncovered != 1 || len(score.Failed) != 1 || len(score.Unasked) != 2 ||
		len(score.Unjudged) != 1 || len(score.Incomplete) != 1 {
		t.Errorf("score = %+v", score)
	}
	if ms := score.Milliseconds["with the LLM"]; ms.Of != 1 || ms.Max != 100 {
		t.Errorf("milliseconds = %+v", score.Milliseconds)
	}
	if (Summary{Scores: []Score{score}}).problems(false) == nil {
		t.Error("a failed request isn't a problem")
	}
}

func TestUnstable(t *testing.T) {
	covered := []string{"a", "b"}
	got := unstable([][]record{
		{{ID: "1", Covered: covered, Rejected: []string{"a", "b"}}},
		{{ID: "1", Covered: covered, Rejected: []string{"b"}}},
	})
	if want := []string{"1:a (rejected in 1 of 2)"}; !slices.Equal(got, want) {
		t.Errorf("got %v", got)
	}
}

func TestNeedsKubeconfig(t *testing.T) {
	t.Setenv("KUBECONFIG", "/nowhere")
	err := run(t.Context(), []string{"preflight", "-data", folder}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "-kubeconfig") {
		t.Errorf("err = %v", err)
	}
}
