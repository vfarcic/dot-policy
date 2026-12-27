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
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/vfarcic/dot-policy/internal/judge"
)

type result string

const (
	resultPassed     result = "passed"
	resultFailed     result = "failed"
	resultIncomplete result = "incomplete"
)

type status string

const (
	statusMatched    status = "matched"
	statusMismatched status = "mismatched"
	// statusUnstable means that only some of the repeats gave the expected answer.
	statusUnstable status = "unstable"
	// statusNotJudged means that at least one repeat got no answer.
	statusNotJudged status = "notJudged"
)

// unknown is the answer when a judge couldn't give one.
const unknown = "unknown"

// report is also the JSON output. README.md documents it.
type report struct {
	Result result `json:"result"`
	// Problems are why nothing was judged.
	Problems []problem `json:"problems,omitempty"`
	// UntestedRules cover none of the examples.
	UntestedRules []string        `json:"untestedRules,omitempty"`
	Examples      []exampleResult `json:"examples"`
	Summary       summary         `json:"summary"`
}

type problem struct {
	File     string `json:"file,omitempty"`
	Document int    `json:"document,omitempty"`
	Message  string `json:"message"`
}

type exampleResult struct {
	File string `json:"file"`
	// Document counts from 1.
	Document int    `json:"document"`
	Kind     string `json:"kind"`
	Name     string `json:"name,omitempty"`
	Expected string `json:"expected"`
	// Rule is the one that has to reject the example.
	Rule     string      `json:"rule,omitempty"`
	Status   status      `json:"status"`
	Redacted []string    `json:"redacted,omitempty"`
	Runs     []runResult `json:"runs"`

	only bool // it is the only document in its file
}

type runResult struct {
	Actual     string          `json:"actual"`
	RejectedBy []string        `json:"rejectedBy,omitempty"`
	Matched    bool            `json:"matched"`
	Verdicts   []verdictResult `json:"verdicts,omitempty"`
	Error      string          `json:"error,omitempty"`
}

type verdictResult struct {
	Rule        string        `json:"rule"`
	Outcome     judge.Outcome `json:"outcome"`
	Score       *float64      `json:"score,omitempty"`
	Threshold   float64       `json:"threshold"`
	Explanation string        `json:"explanation,omitempty"`
}

type summary struct {
	Examples   int `json:"examples"`
	Matched    int `json:"matched"`
	Mismatched int `json:"mismatched"`
	Unstable   int `json:"unstable"`
	NotJudged  int `json:"notJudged"`
	// Requests counts those sent to both judges.
	Requests int64 `json:"requests"`
}

func (r *report) problem(file string, document int, message string) {
	r.Problems = append(r.Problems, problem{file, document, strings.ReplaceAll(message, "\n", "; ")})
}

// add records one repeat.
func (e *exampleResult) add(judged judge.Result, err error) {
	run := runResult{Actual: admit}
	if err != nil {
		run.Error = err.Error()
	}
	judgedAll := err == nil && len(judged.Verdicts) > 0
	for _, v := range judged.Verdicts {
		verdict := verdictResult{Rule: v.Rule, Outcome: v.Outcome, Threshold: v.Threshold, Explanation: v.Explanation}
		if v.Scored {
			verdict.Score = &v.Score
		}
		run.Verdicts = append(run.Verdicts, verdict)
		switch {
		case v.Outcome == judge.Violated:
			run.Actual = reject
			run.RejectedBy = append(run.RejectedBy, v.Rule)
		case !v.Outcome.Complies():
			judgedAll = false
		}
	}
	switch {
	case !judgedAll:
		// Also if another rule rejected it: the answer isn't complete.
		run.Actual = unknown
	case e.Expected == admit:
		run.Matched = run.Actual == admit
	default:
		run.Matched = slices.Contains(run.RejectedBy, e.Rule)
	}
	e.Runs = append(e.Runs, run)
	if len(e.Redacted) == 0 {
		e.Redacted = judged.Redacted
	}
	e.Status = e.status()
}

func (e *exampleResult) status() status {
	if slices.ContainsFunc(e.Runs, func(r runResult) bool { return r.Actual == unknown }) {
		return statusNotJudged
	}
	switch e.matched() {
	case len(e.Runs):
		return statusMatched
	case 0:
		return statusMismatched
	}
	return statusUnstable
}

func (e *exampleResult) matched() int {
	matched := 0
	for _, run := range e.Runs {
		if run.Matched {
			matched++
		}
	}
	return matched
}

func (r *report) summarize() {
	s := &r.Summary
	s.Examples = len(r.Examples)
	for _, e := range r.Examples {
		switch e.Status {
		case statusMatched:
			s.Matched++
		case statusMismatched:
			s.Mismatched++
		case statusUnstable:
			s.Unstable++
		default:
			s.NotJudged++
		}
	}
	switch {
	case len(r.Problems) > 0 || s.NotJudged > 0 || s.Examples == 0:
		r.Result = resultIncomplete
	case s.Matched < s.Examples:
		r.Result = resultFailed
	default:
		r.Result = resultPassed
	}
}

func (r *report) write(out io.Writer, format string) error {
	if format == outputJSON {
		if r.Examples == nil {
			r.Examples = []exampleResult{}
		}
		encoder := json.NewEncoder(out)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		return encoder.Encode(r)
	}
	_, err := io.WriteString(out, r.text())
	return err
}

func (r *report) text() string {
	var out strings.Builder
	line := func(format string, args ...any) {
		out.WriteString(printable(fmt.Sprintf(format, args...)) + "\n")
	}
	for _, p := range r.Problems {
		where := ""
		if p.File != "" {
			where = p.File + ": "
			if p.Document > 0 {
				where = fmt.Sprintf("%s (document %d): ", p.File, p.Document)
			}
		}
		line("PROBLEM     %s%s", where, p.Message)
	}
	for _, e := range r.Examples {
		e.text(line)
	}
	for _, rule := range r.UntestedRules {
		line("WARNING     no example tests the rule %s", rule)
	}
	if len(r.Problems) > 0 {
		line("Result: %s. Nothing was judged.", r.Result)
		return out.String()
	}
	s := r.Summary
	line("Result: %s. %d examples: %d matched, %d mismatched, %d unstable, %d not judged. %d requests to the judges.",
		r.Result, s.Examples, s.Matched, s.Mismatched, s.Unstable, s.NotJudged, s.Requests)
	return out.String()
}

var labels = map[status]string{
	statusMatched: "OK", statusMismatched: "MISMATCH", statusUnstable: "UNSTABLE", statusNotJudged: "NOT JUDGED",
}

func (e *exampleResult) text(line func(string, ...any)) {
	where := e.File
	if !e.only {
		where += fmt.Sprintf(" (document %d)", e.Document)
	}
	line("%-11s %s: %s %s", labels[e.Status], where, e.Kind, e.Name)
	expected := e.Expected
	if e.Rule != "" {
		expected += " by " + e.Rule
	}
	line("  expected: %s", expected)
	if len(e.Runs) > 1 {
		line("  as expected in %d of %d runs", e.matched(), len(e.Runs))
	}
	for i, run := range e.Runs {
		actual := run.Actual
		if actual == reject {
			actual += " by " + strings.Join(run.RejectedBy, ", ")
		}
		name := "actual"
		if len(e.Runs) > 1 {
			name = fmt.Sprintf("run %d", i+1)
		}
		line("  %s: %s", name, actual)
		if run.Error != "" {
			line("    error: %s", run.Error)
		}
		for _, v := range run.Verdicts {
			score := "no score"
			if v.Score != nil {
				score = fmt.Sprintf("score %.3f, threshold %.2f", *v.Score, v.Threshold)
			}
			line("    %s: %s (%s)", v.Rule, v.Outcome, score)
			switch {
			case v.Explanation == "":
			case v.Outcome == judge.Violated || v.Outcome == judge.Overturned:
				line("      LLM: %s", v.Explanation)
			default:
				line("      reason: %s", v.Explanation)
			}
		}
	}
	if len(e.Redacted) > 0 {
		line("  redacted: %s", strings.Join(e.Redacted, ", "))
	}
}

// printable escapes what could change a terminal or start another line, because
// file names and manifests may come from someone else.
func printable(text string) string {
	var out strings.Builder
	for _, c := range text {
		if unicode.IsPrint(c) {
			out.WriteRune(c)
		} else {
			quoted := strconv.QuoteRune(c)
			out.WriteString(quoted[1 : len(quoted)-1])
		}
	}
	return out.String()
}
