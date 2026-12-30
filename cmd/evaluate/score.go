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
	"slices"
	"time"

	"github.com/vfarcic/dot-policy/internal/judge"
)

// Labels in labels.json. A pair without a label should be admitted.
const (
	labelDeny      = "deny"
	labelAllow     = "allow"
	labelAmbiguous = "amb"
)

func (c testCase) expected(rule string) string {
	if label, ok := c.Labels[rule]; ok {
		return label
	}
	return labelAllow
}

// Summary is what summary.json holds.
type Summary struct {
	Date          string                          `json:"date"`
	DecisionModel string                          `json:"decisionModel"`
	LLM           string                          `json:"llm"`
	Threshold     float64                         `json:"threshold"`
	Manifests     int                             `json:"manifests"`
	Runs          []Run                           `json:"runs"`
	Calls         map[judge.Component]CallSummary `json:"calls"`
	HTTPRequests  int64                           `json:"httpRequests"`
	Latency       Percentiles                     `json:"latencySecondsPerManifest"`
}

// Run scores one pass over the manifests.
type Run struct {
	// The decision model alone, at the threshold the experiment used and at the
	// one the engine used.
	DecisionModelAt05       Score `json:"decisionModelAt0.5"`
	DecisionModelAtEngineTh Score `json:"decisionModelAtThreshold"`
	Engine                  Score `json:"engine"`
}

// Score counts as RESULTS.md does. Ambiguous pairs are left out. A manifest is
// violating if any rule should deny it, and clean if every rule should admit it;
// one that is neither has an ambiguous label and isn't counted.
type Score struct {
	ViolationsMissed   Fraction `json:"violationsMissed"`
	ValidPairsRejected Fraction `json:"validPairsRejected"`
	ViolatingAdmitted  Fraction `json:"violatingManifestsAdmitted"`
	CleanBlocked       Fraction `json:"cleanManifestsBlocked"`
	// Pairs without a verdict. They count neither as admitted nor as rejected, so
	// the other numbers are only comparable if this is 0.
	Unjudged int `json:"unjudgedPairs"`
}

// Fraction is a count, its total, and what was counted.
type Fraction struct {
	Count int      `json:"count"`
	Of    int      `json:"of"`
	Which []string `json:"which,omitempty"`
}

func (f *Fraction) add(counted bool, which string) {
	f.Of++
	if counted {
		f.Count++
		f.Which = append(f.Which, which)
	}
}

type decision int

const (
	unjudged decision = iota
	admitted
	rejected
)

func decide(admit bool) decision {
	if admit {
		return admitted
	}
	return rejected
}

func scoreRun(cases []testCase, records []record, threshold float64) Run {
	model := func(threshold float64) func(record) decision {
		return func(r record) decision {
			if r.Score == nil {
				return unjudged
			}
			return decide(*r.Score >= threshold)
		}
	}
	return Run{
		DecisionModelAt05:       score(cases, records, model(0.5)),
		DecisionModelAtEngineTh: score(cases, records, model(threshold)),
		Engine: score(cases, records, func(r record) decision {
			if r.Outcome.Complies() || r.Outcome == judge.Violated {
				return decide(r.Outcome.Complies())
			}
			return unjudged
		}),
	}
}

func score(cases []testCase, records []record, decide func(record) decision) Score {
	var s Score
	byManifest := map[string][]record{}
	for _, r := range records {
		byManifest[r.ID] = append(byManifest[r.ID], r)
		d := decide(r)
		if d == unjudged {
			s.Unjudged++
		}
		switch r.Expected {
		case labelDeny:
			s.ViolationsMissed.add(d == admitted, r.ID+":"+r.Rule)
		case labelAllow:
			s.ValidPairsRejected.add(d == rejected, r.ID+":"+r.Rule)
		}
	}
	for _, c := range cases {
		admit, block := true, false
		labels := make([]string, 0, len(byManifest[c.ID]))
		for _, r := range byManifest[c.ID] {
			d := decide(r)
			admit = admit && d == admitted
			block = block || d == rejected
			labels = append(labels, r.Expected)
		}
		switch {
		case slices.Contains(labels, labelDeny):
			s.ViolatingAdmitted.add(admit, c.ID)
		case !slices.Contains(labels, labelAmbiguous):
			s.CleanBlocked.add(block, c.ID)
		}
	}
	return s
}

// CallSummary adds up the calls to one judge.
type CallSummary struct {
	Calls        int         `json:"calls"`
	Failed       int         `json:"failed"`
	InputTokens  int         `json:"inputTokens"`
	OutputTokens int         `json:"outputTokens"`
	CostUSD      float64     `json:"costUSD"`
	Latency      Percentiles `json:"latencySeconds"`
}

func summarizeCalls(calls []judge.Call, priceIn, priceOut float64) CallSummary {
	var s CallSummary
	latencies := make([]time.Duration, 0, len(calls))
	for _, c := range calls {
		s.Calls++
		if c.Err != nil {
			s.Failed++
		}
		s.InputTokens += c.Usage.InputTokens
		s.OutputTokens += c.Usage.OutputTokens
		latencies = append(latencies, c.Duration)
	}
	s.CostUSD = (float64(s.InputTokens)*priceIn + float64(s.OutputTokens)*priceOut) / 1e6
	s.Latency = percentiles(latencies)
	return s
}

// Percentiles are in seconds.
type Percentiles struct {
	P50 float64 `json:"p50"`
	P95 float64 `json:"p95"`
	Max float64 `json:"max"`
}

func percentiles(durations []time.Duration) Percentiles {
	if len(durations) == 0 {
		return Percentiles{}
	}
	sorted := slices.Sorted(slices.Values(durations))
	at := func(p float64) float64 {
		return sorted[int(p*float64(len(sorted)-1))].Round(time.Millisecond).Seconds()
	}
	return Percentiles{P50: at(0.5), P95: at(0.95), Max: at(1)}
}
