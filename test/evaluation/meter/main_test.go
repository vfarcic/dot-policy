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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/judge/jev"
	"github.com/vfarcic/dot-policy/internal/judge/openai"
)

const key = "no-real-key"

// provider answers like both judges.
func provider(t *testing.T, status int) *httptest.Server {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+key {
			t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
		}
		w.Header().Set("Retry-After", "7")
		w.WriteHeader(status)
		if r.URL.Path == "/a/systemone" {
			_, _ = io.WriteString(w, `{"answers": {"R1": {"type": "noul", "noul": 0.9}, "R2": {"type": "noul", "noul": 0.1}},
				"usage": {"input_tokens": 1000, "output_tokens": 10}}`)
			return
		}
		_, _ = io.WriteString(w, `{"choices": [{"finish_reason": "stop", "message": {"content": "{\"reviews\": []}"}}],
			"usage": {"prompt_tokens": 1000, "completion_tokens": 100}}`)
	}))
	t.Cleanup(server.Close)
	return server
}

func start(t *testing.T, status int, m *meter) string {
	upstream := provider(t, status)
	m.client, m.jev, m.llm = upstream.Client(), upstream.URL+"/a", upstream.URL+"/b"
	m.priceJev, m.priceIn, m.priceOut = 1, 10, 100
	server := httptest.NewServer(m.handler())
	t.Cleanup(server.Close)
	t.Setenv(jev.KeyEnv, key)
	t.Setenv(openai.KeyEnv, key)
	return server.URL
}

var rules = []judge.RuleText{{ID: "R1", Text: "First: rule."}, {ID: "R2", Text: "Second rule."}}

func score(t *testing.T, url string) error {
	model, err := jev.New(jev.Config{URL: url + "/jev", AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	_, err = model.Score(t.Context(), judge.ScoreRequest{Rules: rules, Manifest: "kind: Pod"})
	return err
}

func review(t *testing.T, url string) error {
	model, err := openai.New(openai.Config{URL: url + "/llm", AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	_, err = model.Review(t.Context(), judge.ReviewRequest{Rules: rules, Manifest: "kind: Pod"})
	return err
}

func read(t *testing.T, url string) (State, string) {
	response, err := http.Get(url + "/calls?since=0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	var state State
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	return state, string(data)
}

// TestForwards goes through the real adapters, so that a change of what they send fails here
// and not in a cluster.
func TestForwards(t *testing.T) {
	url := start(t, http.StatusOK, &meter{maxCalls: 10, maxCost: 10})
	if err := score(t, url); err != nil {
		t.Fatal(err)
	}
	if err := review(t, url); err != nil {
		t.Fatal(err)
	}
	state, data := read(t, url)
	if len(state.Calls) != 2 || state.InFlight != 0 || state.Refused != 0 {
		t.Fatalf("state = %+v", state)
	}
	first, second := state.Calls[0], state.Calls[1]
	if first.Component != decisionModel || first.CostUSD != 0.001 ||
		first.Scores["First: rule."] != 0.9 || first.Scores["Second rule."] != 0.1 {
		t.Errorf("decision model: %+v", first)
	}
	if second.Component != llm || second.InputTokens != 1000 || second.OutputTokens != 100 || second.CostUSD != 0.02 {
		t.Errorf("LLM: %+v", second)
	}
	if strings.Contains(data, key) {
		t.Error("the state has the API key")
	}
}

func TestLimitOnCalls(t *testing.T) {
	url := start(t, http.StatusOK, &meter{maxCalls: 2, maxCost: 10})
	for i := range 4 {
		if err := score(t, url); (err == nil) != (i < 2) {
			t.Errorf("call %d: %v", i, err)
		}
	}
	if state, _ := read(t, url); state.Ended != 2 || state.Refused != 2 {
		t.Errorf("state = %+v", state)
	}
}

// TestLimitOnCost: a call that could go over the limit isn't made, although it would likely
// have cost less.
func TestLimitOnCost(t *testing.T) {
	url := start(t, http.StatusOK, &meter{maxCalls: 10, maxCost: 0.5})
	if err := review(t, url); err == nil { // 8,000 tokens at 100 USD per million are 0.80
		t.Error("the call was made")
	}
	if err := score(t, url); err != nil {
		t.Error(err)
	}
	if state, _ := read(t, url); state.Ended != 1 || state.Refused != 1 {
		t.Errorf("state = %+v", state)
	}
}

func TestReservesWhatIsInFlight(t *testing.T) {
	m := &meter{maxCalls: 2, maxCost: 1}
	if !m.begin(0.6) || m.begin(0.6) {
		t.Error("two calls together may cost more than the limit")
	}
	m.end(Call{CostUSD: 0.1}, 0.6)
	if !m.begin(0.6) {
		t.Error("what a call didn't use isn't free again")
	}
	if m.begin(0) {
		t.Error("a third call was allowed")
	}
}

func TestFailures(t *testing.T) {
	url := start(t, http.StatusTooManyRequests, &meter{maxCalls: 10, maxCost: 10})
	response, err := http.DefaultClient.Do(post(t, url+"/jev/systemone", `{}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusTooManyRequests || response.Header.Get("Retry-After") != "7" {
		t.Errorf("answer = %d %v", response.StatusCode, response.Header)
	}
	if state, _ := read(t, url); state.CostUSD != 0 || state.Calls[0].Status != http.StatusTooManyRequests {
		t.Errorf("state = %+v", state)
	}

	// Nor does an answer of the LLM without output tokens say what it cost.
	m := &meter{priceIn: 1, priceOut: 1, priceJev: 1}
	for usage, want := range map[string]float64{
		`{"prompt_tokens": 1000000, "completion_tokens": 1000000}`: 2, `{"prompt_tokens": 1000000}`: 7, `{}`: 7,
	} {
		call := Call{Component: llm, Status: http.StatusOK, CostUSD: 7}
		if m.read(&call, "", []byte(`{"usage": `+usage+`}`)); call.CostUSD != want {
			t.Errorf("%s costs %v, want %v", usage, call.CostUSD, want)
		}
	}

	// Nobody knows what a call without an answer costs.
	m = &meter{maxCalls: 10, maxCost: 10}
	url = start(t, http.StatusOK, m)
	m.jev = "http://127.0.0.1:1"
	response, err = http.DefaultClient.Do(post(t, url+"/jev/systemone", `{"state": "x"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if state, _ := read(t, url); response.StatusCode != http.StatusBadGateway || state.CostUSD == 0 {
		t.Errorf("answer = %d, state = %+v", response.StatusCode, state)
	}
}

func post(t *testing.T, url, body string) *http.Request {
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+key)
	return r
}
