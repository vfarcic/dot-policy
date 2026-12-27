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
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"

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

// report is also the JSON output. docs/testing-rules.md documents it.
type report struct {
	Result result `json:"result"`
	// Problems are why nothing was judged.
	Problems []problem `json:"problems,omitempty"`
	// Warnings don't change the result, unless -fail-on-warnings makes them problems.
	Warnings []problem       `json:"warnings,omitempty"`
	Examples []exampleResult `json:"examples"`
	Summary  summary         `json:"summary"`
}

type problem struct {
	File     string `json:"file,omitempty"`
	Document int    `json:"document,omitempty"`
	Rule     string `json:"rule,omitempty"`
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
	// ByClassifier says that no LLM was asked.
	ByClassifier bool `json:"byClassifier,omitempty"`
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
	r.Problems = append(r.Problems, problem{File: file, Document: document, Message: oneLine(message)})
}

func (r *report) warnFile(file, message string) {
	r.Warnings = append(r.Warnings, problem{File: file, Message: oneLine(message)})
}

func (r *report) warnRule(rule, message string) {
	r.Warnings = append(r.Warnings, problem{Rule: rule, Message: oneLine(message)})
}

func oneLine(message string) string { return strings.ReplaceAll(message, "\n", "; ") }

// where is empty when the problem isn't in an example or a rule file.
func (p problem) where() string {
	switch {
	case p.File == "":
		return ""
	case p.Document > 0:
		return fmt.Sprintf("%s (document %d): ", p.File, p.Document)
	}
	return p.File + ": "
}

// add records one repeat.
func (e *exampleResult) add(judged judge.Result, err error) {
	run := runResult{Actual: admit}
	if err != nil {
		run.Error = err.Error()
	}
	judgedAll := err == nil && len(judged.Verdicts) > 0
	for _, v := range judged.Verdicts {
		verdict := verdictResult{Rule: v.Rule, Outcome: v.Outcome, Threshold: v.Threshold, Explanation: v.Explanation,
			ByClassifier: v.ByClassifier}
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
		var encoded bytes.Buffer
		encoder := json.NewEncoder(&encoded)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(r); err != nil {
			return err
		}
		_, err := io.WriteString(out, printableJSON(encoded.String()))
		return err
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
		line("PROBLEM     %s%s", p.where(), p.Message)
	}
	for _, e := range r.Examples {
		e.text(line)
	}
	for _, w := range r.Warnings {
		line("WARNING     %s%s", w.where(), w.Message)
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
			case v.ByClassifier:
				line("      %s", judge.DecidedAlone)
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

// logCommand is the start of a command that CI systems run anywhere in a line of a
// log, such as ##[error] in GitHub Actions and ##vso[task.setvariable] in Azure
// Pipelines. The other form, ::error::, counts only at the start of a line, where
// the output never has text from files.
var logCommand = regexp.MustCompile(`(##[A-Za-z]*)\[`)

// visible reports whether a character can be seen. IsPrint accepts some that can't,
// which could make two names look the same.
func visible(c rune) bool {
	const brailleBlank = '\u2800'
	return unicode.IsPrint(c) && c != brailleBlank &&
		!unicode.In(c, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// printable escapes what could change a terminal, start another line or be a command
// for a CI system, because file names and manifests may come from someone else.
func printable(text string) string {
	var out strings.Builder
	for _, c := range text {
		if visible(c) {
			out.WriteRune(c)
		} else {
			quoted := strconv.QuoteRuneToASCII(c)
			out.WriteString(quoted[1 : len(quoted)-1])
		}
	}
	return logCommand.ReplaceAllString(out.String(), `$1\x5b`)
}

// printableJSON is printable for encoded JSON. The escapes don't change the data:
// what they replace can only be in strings.
func printableJSON(encoded string) string {
	var out strings.Builder
	for _, c := range encoded {
		if visible(c) || c == '\n' { // the encoder escapes those in strings
			out.WriteRune(c)
			continue
		}
		for _, unit := range utf16.Encode([]rune{c}) {
			_, _ = fmt.Fprintf(&out, `\u%04x`, unit)
		}
	}
	return logCommand.ReplaceAllString(out.String(), `$1\u005b`)
}
