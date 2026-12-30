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
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// answer is what dot-policy said about a manifest.
type answer struct {
	// Rejected are the rules that a rejection names, and Warned those that only warn.
	Rejected []string `json:"rejected,omitempty"`
	Warned   []string `json:"warned,omitempty"`
	Unjudged []string `json:"unjudged,omitempty"`
	// Unnamed counts rules that a message doesn't name, because there are too many.
	Unnamed int `json:"unnamed,omitempty"`
}

// flagged reports whether dot-policy said that the rule is violated.
func (a answer) flagged(rule string) bool {
	return slices.Contains(a.Rejected, rule) || slices.Contains(a.Warned, rule)
}

// verdict reports whether the rule is violated, and whether the answer says so. A message
// names only some of the rules if there are many.
func (a answer) verdict(rule string) (rejected, known bool) {
	rejected = a.flagged(rule)
	return rejected, rejected || a.Unnamed == 0 || slices.Contains(a.Unjudged, rule)
}

// isFlagged reports whether any rule was violated. If none was, the manifest was admitted, and
// those that the message doesn't name are rules that couldn't be judged.
func (a answer) isFlagged() bool { return len(a.Rejected)+len(a.Warned) > 0 }

const (
	deniedBy  = `admission webhook "`
	rejection = "denied the request: dot-policy rejected it because it violates "
)

var (
	denied   = regexp.MustCompile(`(?m)^Rule "([^"]+)": `)
	others   = regexp.MustCompile(`(?m)^It isn't admitted because of (\d+) more rules either: (.*)\.$`)
	warned   = regexp.MustCompile(`^dot-policy: violates rule "([^"]+)" \(not enforced\)`)
	warnedN  = regexp.MustCompile(`^dot-policy: violates (\d+) more rules \(not enforced\)`)
	unjudged = regexp.MustCompile(`^dot-policy: admitted without being judged by rule "([^"]+)"`)
	unjudgeN = regexp.MustCompile(`^dot-policy: admitted without being judged by (\d+) more rules`)
)

// isRejection reports whether an error of the API server is a violation that dot-policy
// found. Everything else is a failure of the evaluation.
func isRejection(message string) bool {
	return strings.Contains(message, deniedBy) && strings.Contains(message, rejection)
}

func parse(message string, warnings []string) answer {
	var a answer
	for _, m := range denied.FindAllStringSubmatch(message, -1) {
		a.Rejected = append(a.Rejected, m[1])
	}
	if m := others.FindStringSubmatch(message); m != nil {
		count, _ := strconv.Atoi(m[1])
		// A long list is cut, perhaps in the middle of a name.
		list, cut := strings.CutSuffix(m[2], "…")
		names := strings.Split(list, ", ")
		if cut {
			names = names[:len(names)-1]
		}
		a.Rejected = append(a.Rejected, names...)
		a.Unnamed += count - len(names)
	}
	for _, w := range warnings {
		if m := warned.FindStringSubmatch(w); m != nil {
			a.Warned = append(a.Warned, m[1])
		} else if m := unjudged.FindStringSubmatch(w); m != nil {
			a.Unjudged = append(a.Unjudged, m[1])
		} else {
			for _, more := range []*regexp.Regexp{warnedN, unjudgeN} {
				if m := more.FindStringSubmatch(w); m != nil {
					count, _ := strconv.Atoi(m[1])
					a.Unnamed += count
				}
			}
		}
	}
	return a
}
