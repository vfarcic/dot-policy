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
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/match"
)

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

func (f Fraction) String() string { return fmt.Sprintf("%d/%d", f.Count, f.Of) }

// Pairs counts pairs of a manifest and a rule. Ambiguous ones aren't scored.
type Pairs struct {
	Missed   Fraction `json:"violationsMissed"`
	Rejected Fraction `json:"validPairsRejected"`
}

// Score is about one run of a scenario.
type Score struct {
	Scenario string `json:"scenario"`
	Run      int    `json:"run"`
	// Manifests that no rule covers aren't counted below.
	Covered   int `json:"manifestsCovered"`
	Uncovered int `json:"manifestsNotCovered"`

	ViolatingAdmitted Fraction `json:"violatingManifestsAdmitted"`
	CleanBlocked      Fraction `json:"cleanManifestsBlocked"`
	// All has every pair whose rule is meant for the manifest, and ByOrigin the same by who
	// wrote the rule.
	All      Pairs            `json:"pairs"`
	ByOrigin map[string]Pairs `json:"pairsByOriginOfRule"`
	// OutOfScope are pairs in "wide" whose rule isn't meant for such a manifest.
	OutOfScope Fraction `json:"rejectedByRulesOutOfScope"`
	// Unjudged pairs have no verdict. They count as admitted.
	Unjudged []string `json:"unjudgedPairs,omitempty"`
	// Failed requests aren't counted at all.
	Failed []string `json:"failedRequests,omitempty"`
	// Incomplete are manifests whose message doesn't name every rule. Their pairs aren't
	// counted.
	Incomplete []string `json:"notAllRulesNamed,omitempty"`
	// Unasked are covered manifests that caused no call.
	Unasked []string `json:"withoutCalls,omitempty"`

	// The decision model alone, from the same scores
	JevAt05 *Alone `json:"decisionModelAt0.5,omitempty"`
	JevAt07 *Alone `json:"decisionModelAt0.7,omitempty"`

	Milliseconds map[string]Percentiles `json:"millisecondsPerRequest,omitempty"`
}

// Alone is what the decision model would have done without the LLM.
type Alone struct {
	ViolatingAdmitted Fraction `json:"violatingManifestsAdmitted"`
	CleanBlocked      Fraction `json:"cleanManifestsBlocked"`
	Pairs             Pairs    `json:"pairs"`
}

// Calls adds up the calls to one judge in a scenario.
type Calls struct {
	Calls        int         `json:"calls"`
	Failed       int         `json:"failed"`
	InputTokens  int         `json:"inputTokens"`
	OutputTokens int         `json:"outputTokens"`
	CostUSD      float64     `json:"costUSD"`
	Milliseconds Percentiles `json:"milliseconds"`
}

// Percentiles of durations.
type Percentiles struct {
	Of  int   `json:"of"`
	P50 int64 `json:"p50"`
	P95 int64 `json:"p95"`
	Max int64 `json:"max"`
}

func percentiles(values []int64) Percentiles {
	if len(values) == 0 {
		return Percentiles{}
	}
	sorted := slices.Sorted(slices.Values(values))
	at := func(p float64) int64 { return sorted[int(p*float64(len(sorted)-1))] }
	return Percentiles{Of: len(values), P50: at(0.5), P95: at(0.95), Max: at(1)}
}

// Summary is what summary.json holds.
type Summary struct {
	Scores []Score `json:"scores"`
	// Unstable are pairs that didn't get the same answer in every run of a scenario.
	Unstable map[string][]string         `json:"unstablePairs"`
	Calls    map[string]map[string]Calls `json:"calls"`
	CostUSD  float64                     `json:"costUSD"`
}

// scorer knows what each rule is meant for.
type scorer struct {
	cases map[string]*testCase
	rules map[string]*policyv1alpha1.Rule
}

func newScorer(d *data) *scorer {
	s := &scorer{cases: map[string]*testCase{}, rules: map[string]*policyv1alpha1.Rule{}}
	for _, c := range d.cases {
		s.cases[c.ID] = c
	}
	for i := range d.rules {
		s.rules[d.rules[i].Name] = &d.rules[i]
	}
	return s
}

// isScored reports whether the label of a pair counts. The labels of the first experiment
// are for all its manifests, those of the other rules only for what they are meant for.
func (s *scorer) isScored(c *testCase, name string) bool {
	rule := s.rules[name]
	return c.First && origin(rule) == originFirst || match.Covers(rule.Spec.Match, c.resource, nil)
}

// tally counts one way of deciding.
type tally struct {
	violating, clean Fraction
	pairs            Pairs
	byOrigin         map[string]Pairs
	outOfScope       Fraction
}

func (s *scorer) count(t *tally, r record, rejected func(rule string) bool) {
	c := s.cases[r.ID]
	var scored []string
	block := false
	for _, rule := range r.Covered {
		pair := r.ID + ":" + rule
		if !s.isScored(c, rule) {
			if r.Unnamed > 0 {
				continue
			}
			t.outOfScope.add(rejected(rule), pair)
			continue
		}
		scored = append(scored, rule)
		block = block || rejected(rule)
		if r.Unnamed > 0 {
			continue
		}
		from := origin(s.rules[rule])
		pairs := t.byOrigin[from]
		switch c.expected(rule) {
		case labelDeny:
			t.pairs.Missed.add(!rejected(rule), pair)
			pairs.Missed.add(!rejected(rule), pair)
		case labelAllow:
			t.pairs.Rejected.add(rejected(rule), pair)
			pairs.Rejected.add(rejected(rule), pair)
		}
		t.byOrigin[from] = pairs
	}
	ambiguous := slices.ContainsFunc(scored, func(rule string) bool { return c.expected(rule) == labelAmbiguous })
	switch {
	case c.violated(scored):
		t.violating.add(!block, r.ID)
	case !ambiguous && len(scored) > 0:
		t.clean.add(block, r.ID)
	}
}

func (s *scorer) score(records []record) Score {
	result := Score{Scenario: records[0].Scenario, Run: records[0].Run, Milliseconds: map[string]Percentiles{}}
	actual := &tally{byOrigin: map[string]Pairs{}}
	alone := map[float64]*tally{0.5: {byOrigin: map[string]Pairs{}}, 0.7: {byOrigin: map[string]Pairs{}}}
	durations := map[string][]int64{}
	hasScores := false
	for _, r := range records {
		if r.Error != "" {
			result.Failed = append(result.Failed, r.ID+": "+r.Error)
			continue
		}
		scores, asked := map[string]float64{}, "not covered"
		for _, call := range r.Calls {
			maps.Copy(scores, call.Scores)
		}
		switch {
		case len(r.Covered) == 0:
			result.Uncovered++
		case len(r.Calls) == 0:
			asked = "no calls"
		case slices.ContainsFunc(r.Calls, func(c call) bool { return c.Component == "llm" }):
			asked = "with the LLM"
		default:
			asked = "decision model only"
		}
		if r.Milliseconds > 0 {
			durations[asked] = append(durations[asked], r.Milliseconds)
		}
		if len(r.Covered) == 0 {
			continue
		}
		result.Covered++
		if len(r.Calls) == 0 && r.Scenario != auditScenario {
			result.Unasked = append(result.Unasked, r.ID)
		}
		for _, rule := range r.Unjudged {
			result.Unjudged = append(result.Unjudged, r.ID+":"+rule)
		}
		if r.Unnamed > 0 {
			result.Incomplete = append(result.Incomplete, r.ID)
		}
		s.count(actual, r, r.flagged)
		if len(scores) == 0 {
			continue
		}
		hasScores = true
		for threshold, t := range alone {
			s.count(t, r, func(rule string) bool {
				score, ok := scores[rule]
				return ok && score < threshold
			})
		}
	}
	for asked, values := range durations {
		result.Milliseconds[asked] = percentiles(values)
	}
	result.ViolatingAdmitted, result.CleanBlocked = actual.violating, actual.clean
	result.All, result.ByOrigin, result.OutOfScope = actual.pairs, actual.byOrigin, actual.outOfScope
	if hasScores {
		of := func(t *tally) *Alone { return &Alone{t.violating, t.clean, t.pairs} }
		result.JevAt05, result.JevAt07 = of(alone[0.5]), of(alone[0.7])
	}
	return result
}

func read[T any](path string) ([]T, error) {
	encoded, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var lines []T
	for line := range bytes.Lines(encoded) {
		var value T
		if err := json.Unmarshal(line, &value); err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
		}
		lines = append(lines, value)
	}
	return lines, nil
}

func addUp(calls []call) map[string]Calls {
	sums, durations := map[string]Calls{}, map[string][]int64{}
	for _, c := range calls {
		sum := sums[c.Component]
		sum.Calls++
		if c.Status != 200 {
			sum.Failed++
		}
		sum.InputTokens += c.InputTokens
		sum.OutputTokens += c.OutputTokens
		sum.CostUSD += c.CostUSD
		sums[c.Component] = sum
		durations[c.Component] = append(durations[c.Component], c.Milliseconds)
	}
	for component, sum := range sums {
		sum.Milliseconds = percentiles(durations[component])
		sums[component] = sum
	}
	return sums
}

// unstable returns the pairs that not every run rejected, and not every run admitted.
func unstable(runs [][]record) []string {
	seen, rejected := map[string]int{}, map[string]int{}
	for _, records := range runs {
		for _, r := range records {
			for _, rule := range r.Covered {
				pair := r.ID + ":" + rule
				seen[pair]++
				if r.flagged(rule) {
					rejected[pair]++
				}
			}
		}
	}
	pairs := []string{}
	for pair, count := range rejected {
		if count < seen[pair] {
			pairs = append(pairs, fmt.Sprintf("%s (rejected in %d of %d)", pair, count, seen[pair]))
		}
	}
	slices.Sort(pairs)
	return pairs
}

func summarize(d *data, o options, out io.Writer) error {
	s := newScorer(d)
	summary := Summary{Unstable: map[string][]string{}, Calls: map[string]map[string]Calls{}}
	for _, scenario := range scenarios {
		var runs [][]record
		var calls []call
		for run := 1; ; run++ {
			records, err := read[record](filepath.Join(o.out, fmt.Sprintf("%s-%d.jsonl", scenario.name, run)))
			if errors.Is(err, os.ErrNotExist) {
				break
			}
			if err != nil {
				return err
			}
			if len(records) == 0 {
				continue
			}
			runs = append(runs, records)
			for _, r := range records {
				calls = append(calls, r.Calls...)
			}
			summary.Scores = append(summary.Scores, s.score(records))
		}
		if scenario.name == auditScenario && len(runs) > 0 {
			var err error
			if calls, err = read[call](filepath.Join(o.out, "audit-calls.jsonl")); err != nil {
				return err
			}
		}
		if len(runs) == 0 {
			continue
		}
		if len(runs) > 1 {
			summary.Unstable[scenario.name] = unstable(runs)
		}
		summary.Calls[scenario.name] = addUp(calls)
		for _, sum := range summary.Calls[scenario.name] {
			summary.CostUSD += sum.CostUSD
		}
	}
	encoded, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(o.out, "summary.json"), append(encoded, '\n'), 0o644); err != nil {
		return err
	}
	if err := printSummary(out, summary); err != nil {
		return err
	}
	return summary.problems(o.fake)
}

func printSummary(out io.Writer, summary Summary) error {
	var text strings.Builder
	line := func(cells ...any) { fmt.Fprintf(&text, "%-17s %11s %9s %9s %9s %8s %9s\n", cells...) }
	line("scenario", "violating", "clean", "missed", "wrongly", "out of", "unjudged")
	line("and run", "admitted", "blocked", "pairs", "rejected", "scope", "pairs")
	for _, s := range summary.Scores {
		line(fmt.Sprintf("%s %d", s.Scenario, s.Run), s.ViolatingAdmitted, s.CleanBlocked,
			s.All.Missed, s.All.Rejected, s.OutOfScope, fmt.Sprint(len(s.Unjudged)))
	}
	for _, name := range slices.Sorted(maps.Keys(summary.Calls)) {
		for _, component := range slices.Sorted(maps.Keys(summary.Calls[name])) {
			c := summary.Calls[name][component]
			fmt.Fprintf(&text, "%s, %s: %d calls, %d failed, %d + %d tokens, $%.4f, p50 %d ms, p95 %d ms\n", name, component,
				c.Calls, c.Failed, c.InputTokens, c.OutputTokens, c.CostUSD, c.Milliseconds.P50, c.Milliseconds.P95)
		}
	}
	fmt.Fprintf(&text, "Estimated cost: $%.4f\n", summary.CostUSD)
	_, err := io.WriteString(out, text.String())
	return err
}

// problems are what makes the numbers useless. Wrong answers of real judges don't count: they
// are the result. The fake ones know the answers, so with them everything has to be right.
func (s Summary) problems(fake bool) error {
	var errs []error
	for _, score := range s.Scores {
		report := func(what string, which []string) {
			if len(which) > 0 {
				errs = append(errs, fmt.Errorf("%s %d: %s: %s", score.Scenario, score.Run, what, strings.Join(which, ", ")))
			}
		}
		report("failed requests", score.Failed)
		report("covered, but nobody was asked", score.Unasked)
		if fake {
			report("violating manifests admitted", score.ViolatingAdmitted.Which)
			report("clean manifests blocked", score.CleanBlocked.Which)
			report("not judged", score.Unjudged)
		}
	}
	return errors.Join(errs...)
}
