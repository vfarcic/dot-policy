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

// Command meter stands between dot-policy and its judges while a cluster is evaluated: it
// counts the calls, adds up what they cost and refuses those above a limit. It is only for
// hack/evaluate-cluster.sh. API keys pass through it and are never kept or logged.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	decisionModel = "decision_model"
	llm           = "llm"

	maxBody = 8 << 20
)

func main() {
	m := &meter{client: &http.Client{
		Timeout: time.Minute,
		// A redirect could send the key somewhere else.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	flag.StringVar(&m.jev, "jev", "", "URL of the decision model, without /systemone")
	flag.StringVar(&m.llm, "llm", "", "URL of the LLM, without /chat/completions")
	flag.IntVar(&m.maxCalls, "max-calls", 0, "calls to both judges together after which all others are refused")
	flag.Float64Var(&m.maxCost, "max-cost", 0, "USD that may not be exceeded, whatever the answers cost")
	flag.Float64Var(&m.priceJev, "jev-price", 0.042, "USD per million input tokens")
	// Input costs 0.10, but what the provider writes to its cache 0.125, and the answers don't
	// say how much that was.
	flag.Float64Var(&m.priceIn, "llm-price-in", 0.125, "USD per million input tokens, at most")
	flag.Float64Var(&m.priceOut, "llm-price-out", 0.50, "USD per million output tokens")
	flag.Parse()
	server := &http.Server{Addr: ":8080", Handler: m.handler(), ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(server.ListenAndServe())
}

// Call is one request that was forwarded.
type Call struct {
	Component    string    `json:"component"`
	Started      time.Time `json:"started"`
	Milliseconds int64     `json:"milliseconds"`
	// Status is 0 if there was no answer.
	Status       int     `json:"status"`
	InputTokens  int     `json:"inputTokens"`
	OutputTokens int     `json:"outputTokens"`
	CostUSD      float64 `json:"costUSD"`
	// Scores are the decision model's, by the text of the rule.
	Scores map[string]float64 `json:"scores,omitempty"`
}

// State is what the evaluation reads.
type State struct {
	// Calls are those that ended, from the number that was asked for.
	Calls    []Call  `json:"calls"`
	Ended    int     `json:"ended"`
	InFlight int     `json:"inFlight"`
	Refused  int     `json:"refused"`
	CostUSD  float64 `json:"costUSD"`
}

type meter struct {
	client                      *http.Client
	jev, llm                    string
	maxCalls                    int
	maxCost                     float64
	priceJev, priceIn, priceOut float64

	mu       sync.Mutex
	calls    []Call
	inFlight int
	refused  int
	spent    float64
	reserved float64 // the most that the calls in flight can cost
}

func (m *meter) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /jev/systemone", func(w http.ResponseWriter, r *http.Request) {
		m.forward(w, r, decisionModel, m.jev+"/systemone")
	})
	mux.HandleFunc("POST /llm/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		m.forward(w, r, llm, m.llm+"/chat/completions")
	})
	mux.HandleFunc("GET /calls", func(w http.ResponseWriter, r *http.Request) {
		since, _ := strconv.Atoi(r.URL.Query().Get("since"))
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(m.state(since)); err != nil {
			log.Print("the state couldn't be sent")
		}
	})
	return mux
}

func (m *meter) state(since int) State {
	m.mu.Lock()
	defer m.mu.Unlock()
	since = min(max(since, 0), len(m.calls))
	return State{
		Calls: append([]Call{}, m.calls[since:]...), Ended: len(m.calls),
		InFlight: m.inFlight, Refused: m.refused, CostUSD: m.spent,
	}
}

// begin reserves the most that a call can cost, so that the limit also holds for calls at
// the same time.
func (m *meter) begin(most float64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.calls)+m.inFlight >= m.maxCalls || m.spent+m.reserved+most > m.maxCost {
		m.refused++
		return false
	}
	m.inFlight++
	m.reserved += most
	return true
}

func (m *meter) end(call Call, most float64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.inFlight--
	m.reserved -= most
	m.spent += call.CostUSD
	m.calls = append(m.calls, call)
}

func (m *meter) cost(component string, input, output int) float64 {
	if component == decisionModel {
		return float64(input) * m.priceJev / 1e6
	}
	return (float64(input)*m.priceIn + float64(output)*m.priceOut) / 1e6
}

func (m *meter) forward(w http.ResponseWriter, r *http.Request, component, url string) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		http.Error(w, "the request can't be read", http.StatusBadRequest)
		return
	}
	var request struct {
		State     string `json:"state"`
		MaxTokens int    `json:"max_completion_tokens"`
	}
	if err := json.Unmarshal(body, &request); err != nil || component == llm && request.MaxTokens <= 0 {
		http.Error(w, "the most that the request can cost isn't known", http.StatusBadRequest)
		return
	}
	// A token has more than two bytes on average, by far.
	most := m.cost(component, len(body)/2, request.MaxTokens)
	if !m.begin(most) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error": {"code": "evaluation_limit_reached"}}`)
		return
	}
	// Without an answer nobody knows what it cost.
	call := Call{Component: component, Started: time.Now().UTC(), CostUSD: most}
	status, header, answer, err := m.send(r, url, body)
	call.Milliseconds = time.Since(call.Started).Milliseconds()
	if err == nil {
		call.Status = status
		m.read(&call, request.State, answer)
	}
	m.end(call, most)
	if err != nil {
		http.Error(w, "the judge didn't answer", http.StatusBadGateway)
		return
	}
	for _, name := range []string{"Content-Type", "Retry-After"} {
		if value := header.Get(name); value != "" {
			w.Header().Set(name, value)
		}
	}
	w.WriteHeader(status)
	_, _ = w.Write(answer)
}

func (m *meter) send(r *http.Request, url string, body []byte) (int, http.Header, []byte, error) {
	request, err := http.NewRequestWithContext(r.Context(), http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, err
	}
	for _, name := range []string{"Content-Type", "Authorization"} {
		if value := r.Header.Get(name); value != "" {
			request.Header.Set(name, value)
		}
	}
	response, err := m.client.Do(request)
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = response.Body.Close() }()
	answer, err := io.ReadAll(io.LimitReader(response.Body, maxBody+1))
	if err == nil && len(answer) > maxBody {
		err = errors.New("the answer is too long")
	}
	return response.StatusCode, response.Header, answer, err
}

// read takes tokens and scores from an answer. One that doesn't say all that it used counts
// as the most it can cost, and one with an error as free.
func (m *meter) read(call *Call, state string, answer []byte) {
	if call.Status != http.StatusOK {
		call.CostUSD = 0
		return
	}
	var reply struct {
		Answers map[string]struct {
			Noul *float64 `json:"noul"`
		} `json:"answers"`
		Usage struct {
			Input      int `json:"input_tokens"`
			Output     int `json:"output_tokens"`
			Prompt     int `json:"prompt_tokens"`
			Completion int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if json.Unmarshal(answer, &reply) != nil {
		return
	}
	call.InputTokens, call.OutputTokens = reply.Usage.Input+reply.Usage.Prompt, reply.Usage.Output+reply.Usage.Completion
	// Output of the decision model is free.
	if call.InputTokens > 0 && (call.OutputTokens > 0 || call.Component == decisionModel) {
		call.CostUSD = m.cost(call.Component, call.InputTokens, call.OutputTokens)
	}
	// The state starts with a line for each rule: its ID and its text.
	rules, _, _ := strings.Cut(state, "\n\n")
	for line := range strings.Lines(rules) {
		id, text, _ := strings.Cut(strings.TrimSpace(line), ": ")
		if a, ok := reply.Answers[id]; ok && a.Noul != nil {
			if call.Scores == nil {
				call.Scores = map[string]float64{}
			}
			call.Scores[text] = *a.Noul
		}
	}
}
