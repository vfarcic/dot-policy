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

package webhook

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/metrics"
)

// Messages have one sentence after another, on lines of their own. kubectl shows the
// lines; Argo CD and Flux may join them in the status of a sync, and they still read
// well.

const (
	maxRuleText  = 300 // characters
	maxShown     = 5   // rules with details
	maxRedacted  = 10  // paths
	maxPathShown = 120
	// Clients drop warnings that are much longer.
	maxWarning = 240
)

func tooBig(message string) decision {
	return decision{
		reason: metrics.AdmissionTooBig, code: http.StatusForbidden,
		message: "dot-policy rejected it: " + message + ". Make it smaller, for example by splitting it.",
	}
}

func tooMany() decision {
	return decision{
		reason: metrics.AdmissionTooMany, code: http.StatusTooManyRequests,
		message: "dot-policy hasn't judged it: too many of your manifests are waiting for the judges. " +
			"Nothing is wrong with this one. Try again in a moment.",
	}
}

// denial says which rules keep the manifest out, why, and what to do about it.
func (s *submission) denial(violated, unreviewable, blocked []finding, redacted []string) string {
	var lines []string
	add := func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	details := func(findings []finding, explain func(finding) string) {
		for i, f := range findings {
			if i == maxShown {
				add("It isn't admitted because of %d more rules either: %s.", len(findings)-i, limit(strings.Join(names(findings[i:]), ", "), maxRuleText))
				return
			}
			add("Rule %q: %s", f.rule.Name, sentence(limit(judge.OneLine(f.rule.Spec.Rule), maxRuleText)))
			add("%s", explain(f))
		}
	}
	if len(violated) > 0 {
		add("dot-policy rejected it because it violates %s.", count(len(violated)))
		details(violated, func(f finding) string {
			return "Explanation, written by a model: " + sentence(f.verdict.Explanation)
		})
	}
	if len(unreviewable) > 0 {
		add("dot-policy rejected it because it seems to violate %s and couldn't be reviewed.", count(len(unreviewable)))
		details(unreviewable, func(f finding) string {
			return "Reason: " + sentence(f.verdict.Failure.Message) + " Something unusual in the manifest can cause that."
		})
	}
	if len(blocked) > 0 {
		add("dot-policy couldn't judge it, and %s let nothing in without being judged.", count(len(blocked)))
		details(blocked, func(f finding) string { return "Reason: " + sentence(problem(f.verdict.Failure)) })
	}
	if len(redacted) > 0 && len(violated)+len(unreviewable) > 0 {
		add("The models couldn't see these fields, because they look like secrets: %s.", paths(redacted))
	}

	switch {
	case len(violated)+len(unreviewable) == 0:
		add("Try again later.")
	case !s.resource.Namespaced:
		add("To fix it, change the manifest. If the rule is wrong, ask those who maintain it.")
	case s.object.GetName() == "":
		add("To fix it, change the manifest. If the rule shouldn't apply here, give the resource a fixed name and ask for an Exemption for it.")
	default:
		resource := s.resource.Resource
		if s.resource.Group != "" {
			resource += "." + s.resource.Group
		}
		add("To fix it, change the manifest. If the rule shouldn't apply here, ask for an Exemption (%s) in the namespace %q for %s %q.",
			strings.TrimPrefix(ownCRDSuffix, "."), s.resource.Namespace, resource, s.object.GetName())
	}
	return strings.Join(lines, "\n")
}

func count(rules int) string {
	if rules == 1 {
		return "1 rule"
	}
	return fmt.Sprintf("%d rules", rules)
}

// problem describes a failure without details that only operators need.
func problem(f judge.Failure) string {
	if f.Reason == judge.ReasonRulesTooBig {
		return f.Message
	}
	return fmt.Sprintf("the %s didn't answer (%s)", f.Component, f.Reason)
}

// unjudgedWarnings has one warning per rule, up to a limit.
func unjudgedWarnings(findings []finding) []string {
	var warnings []string
	for i, f := range findings {
		if i == maxShown {
			return append(warnings, fmt.Sprintf("dot-policy: admitted without being judged by %d more rules", len(findings)-i))
		}
		warnings = append(warnings, limit(fmt.Sprintf("dot-policy: admitted without being judged by rule %q; it will be audited. Reason: %s",
			f.rule.Name, problem(f.verdict.Failure)), maxWarning))
	}
	return warnings
}

func paths(redacted []string) string {
	shown := redacted[:min(len(redacted), maxRedacted)]
	list := make([]string, len(shown))
	for i, path := range shown {
		list[i] = limit(judge.OneLine(path), maxPathShown)
	}
	text := strings.Join(list, ", ")
	if more := len(redacted) - len(shown); more > 0 {
		text += fmt.Sprintf(" and %d more", more)
	}
	return text
}

func limit(text string, characters int) string {
	if runes := []rune(text); len(runes) > characters {
		return string(runes[:characters]) + "…"
	}
	return text
}

// sentence makes sure that the text ends like one.
func sentence(text string) string {
	if text == "" || strings.ContainsAny(text[len(text)-1:], ".!?") || strings.HasSuffix(text, "…") {
		return text
	}
	return text + "."
}
