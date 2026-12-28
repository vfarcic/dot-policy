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
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/match"
)

const (
	folder = "../../../research/2026-12-cluster"

	usOnly        = "aws-us-only"
	encrypted     = "db-encrypted"
	bucketNonUS   = "a-s3-bucket-nonus"
	bucketUS      = "a-s3-bucket-us"
	queueNonUS    = "a-sqs-nonus"
	decisionModel = "decision_model"
	half          = "1/2"
	oneOfOne      = "1/1"
	noneOfOne     = "0/1"
	probes        = "probes"
	nodePort      = "node-port"
	goodWorkload  = "w-deployment-ok"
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
	for _, id := range []string{"w-deployment-careless", goodWorkload} {
		if !slices.ContainsFunc(d.casesOf(scenarios[1]), func(c *testCase) bool { return c.ID == id }) {
			t.Errorf("%s isn't in the scenario wide", id)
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
	yes, no := map[string]float64{usOnly: 0.6, encrypted: 0.9}, map[string]float64{usOnly: 0.1}
	score := s.score([]record{
		// Violates aws-us-only
		{Scenario: "x", Run: 1, ID: bucketNonUS, Covered: []string{usOnly, encrypted}, Milliseconds: 100,
			Calls: []call{{Component: decisionModel, Scores: yes}, {Component: "llm"}}},
		{ID: queueNonUS, Covered: []string{usOnly}, Rejected: []string{usOnly}, Milliseconds: 10,
			Calls: []call{{Component: decisionModel, Scores: no}}},
		// Clean, except for a rule that isn't meant for it
		{ID: bucketUS, Covered: []string{usOnly, probes}, Rejected: []string{probes},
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
		"not named":                  {score.Uncertain, "0/0"},
		"violating, if judged":       {score.Judged.ViolatingAdmitted, half},
		"violating admitted":         {score.ViolatingAdmitted, half},
		"clean blocked":              {score.CleanBlocked, half},
		"missed":                     {score.All.Missed, half},
		"rejected":                   {score.All.Rejected, "1/3"},
		"first rules":                {score.ByOrigin[originFirst].Missed, half},
		"out of scope":               {score.OutOfScope, oneOfOne},
		"decision model alone, 0.5":  {score.JevAt05.ViolatingAdmitted, half},
		"decision model alone, 0.7":  {score.JevAt07.ViolatingAdmitted, "0/2"},
		"decision model, valid, 0.7": {score.JevAt07.Pairs.Rejected, noneOfOne},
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

// TestManyViolations: a message names only some of the rules.
func TestManyViolations(t *testing.T) {
	s := newScorer(loadAll(t))
	score := s.score([]record{
		{Scenario: "x", Run: 1, ID: "w-deployment-careless",
			Covered: []string{probes, "privileged", nodePort, "cron-frequency"}, Warned: []string{probes},
			Unnamed: 1, Calls: []call{{Component: decisionModel,
				Scores: map[string]float64{probes: 0.1, "privileged": 0.1, nodePort: 0.9, "cron-frequency": 0.9}}}},
		// Nobody knows whether it was rejected for a rule that is meant for it.
		{ID: goodWorkload, Covered: []string{nodePort, probes}, Rejected: []string{nodePort}, Unnamed: 1},
	})
	if score.All.Missed.String() != noneOfOne || score.Uncertain.String() != "1/2" || score.CleanBlocked.Of != 0 ||
		score.ViolatingAdmitted.String() != noneOfOne || len(score.Incomplete) != 2 {
		t.Errorf("score = %+v", score)
	}
	// The scores of the decision model are complete.
	if missed := score.JevAt05.Pairs.Missed; missed.String() != "0/2" {
		t.Errorf("decision model: %s", missed)
	}
}

func TestUnjudged(t *testing.T) {
	s := newScorer(loadAll(t))
	covered := []string{usOnly}
	score := s.score([]record{
		{Scenario: "x", Run: 1, ID: queueNonUS, Covered: covered, Unjudged: covered},
		{ID: bucketNonUS, Covered: covered, Rejected: covered},
		{ID: "a-sqs-us", Covered: covered, Unjudged: covered},
		{ID: bucketUS, Covered: covered, Rejected: covered},
	})
	if score.ViolatingAdmitted.String() != half || score.All.Rejected.String() != half {
		t.Errorf("score = %+v", score)
	}
	if j := score.Judged; j.ViolatingAdmitted.String() != noneOfOne || j.CleanBlocked.String() != oneOfOne ||
		j.Pairs.Missed.String() != noneOfOne || j.Pairs.Rejected.String() != oneOfOne {
		t.Errorf("judged = %+v", j)
	}
}

// TestAdmittedUnjudged: a manifest that nobody judged was admitted, also if the warning doesn't
// name every rule.
func TestAdmittedUnjudged(t *testing.T) {
	s := newScorer(loadAll(t))
	covered := []string{usOnly, encrypted, "data-not-public"}
	score := s.score([]record{
		{Scenario: "x", Run: 1, ID: bucketNonUS, Covered: covered, Unjudged: covered[1:2], Unnamed: 2},
		{ID: bucketUS, Covered: covered, Unjudged: covered[1:2], Unnamed: 2},
		// Only some of its rules weren't judged, and nobody knows which.
		{ID: queueNonUS, Covered: covered, Unjudged: covered[1:2], Unnamed: 1},
	})
	if score.ViolatingAdmitted.String() != "2/2" || score.CleanBlocked.String() != noneOfOne ||
		score.All.Missed.String() != "2/2" || score.Uncertain.Of != 0 ||
		len(score.Unjudged) != 7 || score.UnjudgedUnnamed != 1 {
		t.Errorf("score = %+v", score)
	}
	if j := score.Judged; j.ViolatingAdmitted.Of != 0 || j.Pairs.Missed.Of != 0 {
		t.Errorf("judged = %+v", j)
	}
}

// TestSameSum: the order of additions changes the last digits of a sum.
func TestSameSum(t *testing.T) {
	d, dir := loadAll(t), t.TempDir()
	const big = 1e16
	calls := func(costs map[string]float64) (list []call) {
		for component, cost := range costs {
			list = append(list, call{Component: component, Status: http.StatusOK, CostUSD: cost})
		}
		return list
	}
	for scenario, costs := range map[string]map[string]float64{
		scenarios[0].name: {decisionModel: big}, scenarios[1].name: {decisionModel: 1, "llm": -big},
	} {
		if err := write(dir, scenario+"-1.jsonl", []record{{Scenario: scenario, Run: 1, ID: goodWorkload,
			Covered: []string{probes}, Calls: calls(costs)}}); err != nil {
			t.Fatal(err)
		}
	}
	for range 20 {
		var out strings.Builder
		if err := summarize(d, options{out: dir}, &out); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "Estimated cost: $0.0000\n") {
			t.Fatalf("the sum depends on the order: %s", out.String())
		}
	}
}

// TestAuditNotFinished: objects without a result look as if they complied.
func TestAuditNotFinished(t *testing.T) {
	d := loadAll(t)
	dir := t.TempDir()
	for name, c := range map[string]struct {
		status audited
		fails  bool
	}{
		"complete":     {audited{Rule: probes, Reason: policyv1alpha1.ReasonComplete}, false},
		"not judged":   {audited{Rule: probes, Reason: policyv1alpha1.ReasonNotJudged, NotJudged: 1}, false},
		"paused":       {audited{Rule: probes, Reason: policyv1alpha1.ReasonJudgeFailing, Pending: 3}, true},
		"next audit":   {audited{Rule: probes, Reason: policyv1alpha1.ReasonNotJudged, Pending: 1}, true},
		"never":        {auditedOf([]policyv1alpha1.Rule{{Name: probes}})[0], true},
		"no reports":   {audited{Rule: probes, Reason: policyv1alpha1.ReasonReportsUnavailable}, true},
		"unfinished":   {audited{Rule: probes, Reason: policyv1alpha1.ReasonUnfinished}, true},
		"daily budget": {audited{Rule: probes, Reason: policyv1alpha1.ReasonDailyLimitReached, Pending: 1}, true},
	} {
		if err := errors.Join(
			write(dir, "audit-1.jsonl", []record{
				{Scenario: auditScenario, Run: 1, ID: goodWorkload, Covered: []string{probes}},
			}),
			write(dir, "audit-calls.jsonl", []call{}), write(dir, auditStatusFile, []audited{c.status}),
		); err != nil {
			t.Fatal(err)
		}
		err := summarize(d, options{out: dir}, io.Discard)
		if (err != nil) != c.fails || (unfinished([]audited{c.status}) != "") != c.fails {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestQuiet: a call that is still running belongs to the manifest before.
func TestQuiet(t *testing.T) {
	answers := []meterState{{Ended: 1, InFlight: 1}, {Ended: 2}, {Ended: 3}, {Ended: 3}}
	for pause, want := range map[time.Duration]int{untilEnded: 2, time.Millisecond: 3} {
		asked := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if err := json.NewEncoder(w).Encode(answers[min(asked, len(answers)-1)]); err != nil {
				t.Error(err)
			}
			asked++
		}))
		clientset, err := kubernetes.NewForConfig(&rest.Config{Host: server.URL})
		if err != nil {
			t.Fatal(err)
		}
		state, err := (&cluster{clientset: clientset}).quiet(t.Context(), 0, pause)
		if err != nil || state.Ended != want || state.InFlight != 0 {
			t.Errorf("pause %s: %+v, %v", pause, state, err)
		}
		server.Close()
	}
}

func TestUnstable(t *testing.T) {
	covered := []string{"a", "b"}
	got := unstable([][]record{
		{{ID: "1", Covered: covered, Rejected: []string{"a", "b"}}},
		{{ID: "1", Covered: covered, Rejected: []string{"b"}}},
		// These don't say that the answer changed.
		{{ID: "1", Covered: covered, Unjudged: []string{"b"}, Unnamed: 1}},
		{{ID: "1", Covered: covered, Error: "timeout"}},
	})
	if want := []string{"1:a (rejected in 1 of 2)"}; !slices.Equal(got, want) {
		t.Errorf("got %v", got)
	}
}

// TestGroups: rules cover custom resources of every group, whatever manifests are chosen.
func TestGroups(t *testing.T) {
	var all, some strings.Builder
	for out, only := range map[*strings.Builder]string{&all: "", &some: goodWorkload} {
		if err := run(t.Context(), []string{"groups", "-data", folder, "-only", only}, out); err != nil {
			t.Fatal(err)
		}
	}
	if all.String() != some.String() || !strings.Contains(all.String(), "rds.aws.m.upbound.io") {
		t.Errorf("all: %q, with -only: %q", all.String(), some.String())
	}
}

func TestNeedsKubeconfig(t *testing.T) {
	t.Setenv("KUBECONFIG", "/nowhere")
	err := run(t.Context(), []string{"preflight", "-data", folder}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "-kubeconfig") {
		t.Errorf("err = %v", err)
	}
}
