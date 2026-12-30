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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/judge/jev"
	"github.com/vfarcic/dot-policy/internal/judge/openai"
)

const (
	research = "../../research/2026-12-admission"
	dataFlag = "-data"
)

// fakes answers like Jev, admitting everything but R1, and like an LLM that
// confirms every violation. It counts the requests.
func fakes(t *testing.T) (url string, requests *atomic.Int64) {
	t.Helper()
	t.Setenv(jev.KeyEnv, "k")
	t.Setenv(openai.KeyEnv, "k")
	requests = &atomic.Int64{}
	mux := http.NewServeMux()
	mux.HandleFunc("/systemone", func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		answers := map[string]any{}
		for _, id := range []string{"R1", "R2", "R3", "R4", "R5", "R6"} {
			score := 1.0
			if id == "R1" {
				score = 0.6
			}
			answers[id] = map[string]any{"type": "noul", "noul": score}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"answers": answers, "usage": map[string]int{"input_tokens": 1000}})
	})
	mux.HandleFunc("/chat/completions", func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		content := `{"reviews": [{"rule": "R1", "explanation": "x", "verdict": "violated"}]}`
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"finish_reason": "stop", "message": map[string]any{"content": content}}},
			"usage":   map[string]int{"prompt_tokens": 1000, "completion_tokens": 100},
		})
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server.URL, requests
}

func evaluate(t *testing.T, args ...string) (Summary, *atomic.Int64) {
	t.Helper()
	url, requests := fakes(t)
	var out strings.Builder
	args = append([]string{dataFlag, research, "-jev-url", url, "-llm-url", url, "-allow-http"}, args...)
	if err := run(t.Context(), args, &out); err != nil {
		t.Fatal(err)
	}
	var summary Summary
	if err := json.Unmarshal([]byte(out.String()), &summary); err != nil {
		t.Fatal(err)
	}
	return summary, requests
}

// TestTotals checks that manifests and pairs are counted as in RESULTS.md: 59
// violations and 614 valid pairs, 56 violating and 47 clean manifests.
func TestTotals(t *testing.T) {
	dir := t.TempDir()
	summary, requests := evaluate(t, "-max-calls", "230", "-out", dir)
	engine := summary.Runs[0].Engine
	if engine.ViolationsMissed.Of != 59 || engine.ValidPairsRejected.Of != 614 ||
		engine.ViolatingAdmitted.Of != 56 || engine.CleanBlocked.Of != 47 ||
		engine.CleanBlocked.Count != 47 || engine.Unjudged != 0 {
		t.Errorf("engine = %+v", engine)
	}
	if at05 := summary.Runs[0].DecisionModelAt05; at05.CleanBlocked.Count != 0 || at05.ViolatingAdmitted.Count != 56 {
		t.Errorf("decision model at 0.5 = %+v", at05)
	}
	if requests.Load() != 230 || summary.HTTPRequests != 230 {
		t.Errorf("%d requests, reported %d", requests.Load(), summary.HTTPRequests)
	}
	llm := summary.Calls[judge.ComponentLLM]
	if llm.Calls != 115 || llm.InputTokens != 115_000 || llm.CostUSD < 0.01724 || llm.CostUSD > 0.01726 {
		t.Errorf("LLM calls = %+v", llm)
	}
	verdicts, err := os.ReadFile(filepath.Join(dir, "verdicts.jsonl"))
	if err != nil || strings.Count(string(verdicts), "\n") != 690 {
		t.Errorf("%d verdicts, %v", strings.Count(string(verdicts), "\n"), err)
	}
}

func TestWithoutLLM(t *testing.T) {
	summary, requests := evaluate(t, "-without-llm", "-threshold", "0.7", "-max-calls", "115")
	if engine := summary.Runs[0].Engine; engine.CleanBlocked.Count != 47 || engine.Unjudged != 0 {
		t.Errorf("engine = %+v", engine)
	}
	if requests.Load() != 115 || summary.LLM != "none" || summary.Calls[judge.ComponentLLM].Calls != 0 {
		t.Errorf("%d requests, summary = %+v", requests.Load(), summary)
	}
}

func TestCallLimit(t *testing.T) {
	summary, requests := evaluate(t, "-max-calls", "3", "-limit", "10", "-repeats", "2")
	if requests.Load() != 3 || summary.HTTPRequests != 3 {
		t.Errorf("%d requests, reported %d, want 3", requests.Load(), summary.HTTPRequests)
	}
	if summary.Runs[1].Engine.Unjudged != 60 {
		t.Errorf("%d unjudged pairs in the second run, want 60", summary.Runs[1].Engine.Unjudged)
	}
}

func TestScore(t *testing.T) {
	cases := []testCase{
		{ID: "bad", Labels: map[string]string{"R1": labelDeny, "R2": labelAmbiguous}},
		{ID: "clean"},
		{ID: "ambiguous", Labels: map[string]string{"R2": labelAmbiguous}},
	}
	outcomes := map[string][2]judge.Outcome{
		// Blocked, though by the wrong rule: the violation is missed but not admitted.
		"bad":       {judge.Passed, judge.Violated},
		"clean":     {judge.Overturned, judge.CouldNotJudge},
		"ambiguous": {judge.Passed, judge.Violated},
	}
	records := make([]record, 0, 2*len(cases))
	for _, c := range cases {
		for i, rule := range []string{"R1", "R2"} {
			records = append(records, record{ID: c.ID, Rule: rule, Expected: c.expected(rule), Outcome: outcomes[c.ID][i]})
		}
	}
	got := scoreRun(cases, records, 0.7).Engine
	want := Score{
		ViolationsMissed:   Fraction{Count: 1, Of: 1, Which: []string{"bad:R1"}},
		ValidPairsRejected: Fraction{Of: 3},
		ViolatingAdmitted:  Fraction{Of: 1},
		CleanBlocked:       Fraction{Of: 1},
		Unjudged:           1,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("score = %+v", got)
	}
}

func TestInvalidArguments(t *testing.T) {
	fakes(t)
	for _, args := range [][]string{
		{"-max-calls", "0"}, {"extra"}, {"-only", "missing", dataFlag, research}, {dataFlag, "missing"},
	} {
		if err := run(t.Context(), args, &strings.Builder{}); err == nil {
			t.Errorf("%v was accepted", args)
		}
	}
}
