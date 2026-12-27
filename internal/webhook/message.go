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
	"math/rand/v2"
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
	// The API server cuts warnings after 256 characters if all of a request have more than
	// 4,096, which includes those of other webhooks.
	maxWarning   = 240
	maxNameShown = 80 // of a rule, in a warning
)

// Seconds until a client should try again. client-go, and so kubectl, does it by itself
// up to ten times before it shows the message, so these must not be long. With a short
// timeout, the judges go on working on the first request.
const (
	retryShort   = 2
	retryQueued  = 3
	retryLimited = 5
	retrySpread  = 5 // is added at random, so that not all come back at once
	retryBlocked = 5
)

// rejection is what a rule with onJudgeFailure: Block answers if a manifest couldn't be
// judged. Clients try again by themselves if there is a time after which they should, which
// is only where that can help.
type rejection struct {
	code       int32
	retryAfter int32 // seconds
	spread     bool
	advice     string
}

var rejections = map[metrics.AdmissionReason]rejection{
	metrics.AdmissionUnjudged: {code: http.StatusServiceUnavailable, retryAfter: retryBlocked, advice: "Try again later."},
	metrics.AdmissionRateLimited: {code: http.StatusTooManyRequests, retryAfter: retryLimited, spread: true,
		advice: "Try again in a minute. If it happens often, ask those who maintain dot-policy for a higher limit."},
	metrics.AdmissionTooMany: {code: http.StatusTooManyRequests, retryAfter: retryQueued, spread: true, advice: "Try again in a moment."},
	metrics.AdmissionTooShort: {code: http.StatusGatewayTimeout, retryAfter: retryShort,
		advice: "Try again with a longer timeout, 30 seconds or more, for example with --request-timeout."},
	metrics.AdmissionCanceled: {code: http.StatusGatewayTimeout, retryAfter: retryShort, advice: "Try again."},
	metrics.AdmissionTooBig:   {code: http.StatusForbidden, advice: "Make it smaller, for example by splitting it."},
	metrics.AdmissionRulesTooBig: {code: http.StatusForbidden,
		advice: "Nothing is wrong with this manifest: those who maintain the rules have to shorten them, or let them cover less."},
	metrics.AdmissionUnreviewable: {code: http.StatusForbidden, advice: "Something unusual in the manifest can cause that, so change it."},
	metrics.AdmissionUnreadable:   {code: http.StatusForbidden, advice: "Check that it is valid."},
	metrics.AdmissionError:        {code: http.StatusInternalServerError, advice: "Ask those who maintain dot-policy to look at its log."},
}

// reject returns a denial without a message.
func (r rejection) reject(reason metrics.AdmissionReason) decision {
	d := decision{reason: reason, unjudged: true, code: r.code, retryAfter: r.retryAfter}
	if r.spread {
		d.retryAfter += rand.Int32N(retrySpread)
	}
	return d
}

// withoutRules answers a request if not even its rules are known. Only what a rule with
// onJudgeFailure: Block covers is sent to the entry for blocking, without what is needed to
// recover, so there it is rejected.
func withoutRules(path string, c cause) decision {
	if path == blockingPath {
		r := rejections[c.reason]
		d := r.reject(c.reason)
		d.message = fmt.Sprintf("dot-policy couldn't judge it: %s %s", sentence(c.text), r.advice)
		return d
	}
	d := admit(c.reason)
	if path == warningPath {
		return d
	}
	d.unjudged = true
	d.warnings = []string{"dot-policy: admitted without being judged. Reason: " + c.text}
	return d
}

// denial says which rules keep the manifest out, why, and what to do about it.
func (s *submission) denial(violated, blocked []finding, redacted []string, advice string) string {
	var lines []string
	add := func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	details := func(findings []finding, explain func(finding) string) {
		for i, f := range findings {
			if i == maxShown {
				add("It isn't admitted because of %d more rules either: %s.", len(findings)-i, limit(strings.Join(namesOf(findings[i:]), ", "), maxRuleText))
				return
			}
			add("Rule %q: %s", f.rule.Name, sentence(limit(judge.OneLine(f.rule.Spec.Rule), maxRuleText)))
			add("%s", explain(f))
		}
	}
	if len(violated) > 0 {
		add("dot-policy rejected it because it violates %s.", count(len(violated)))
		details(violated, func(f finding) string {
			if f.verdict.ByClassifier { // the text of the rule is there already
				return judge.DecidedAlone
			}
			return "Explanation, written by a model: " + sentence(f.verdict.Explanation)
		})
	}
	if len(blocked) > 0 {
		lets := "lets"
		if len(blocked) > 1 {
			lets = "let"
		}
		add("dot-policy couldn't judge it, and %s %s nothing in without being judged.", count(len(blocked)), lets)
		details(blocked, func(f finding) string {
			if isFlagged(f) {
				return "Reason: it may violate the rule, and " + sentence(f.text)
			}
			return "Reason: " + sentence(f.text)
		})
	}
	if len(violated) > 0 {
		if len(redacted) > 0 {
			add("The models couldn't see these fields, because they look like secrets: %s.", paths(redacted))
		}
		advice = "To fix it, change the manifest."
	}
	if d := rejections[blockedReason(blocked)]; len(violated) == 0 && d.retryAfter > 0 {
		add("%s", advice)
	} else {
		add("%s %s", advice, s.wayAround())
	}
	return strings.Join(lines, "\n")
}

// wayAround says what to do if a rule is wrong about the manifest.
func (s *submission) wayAround() string {
	switch {
	case !s.resource.Namespaced:
		return "If the rule is wrong, ask those who maintain it."
	case s.name == "":
		return "If the rule shouldn't apply here, give the resource a fixed name and ask for an Exemption for it."
	}
	resource := s.resource.Resource
	if s.resource.Group != "" {
		resource += "." + s.resource.Group
	}
	return fmt.Sprintf("If the rule shouldn't apply here, ask for an Exemption (%s) in the namespace %q for %s %q.",
		strings.TrimPrefix(ownCRDSuffix, "."), s.resource.Namespace, resource, s.name)
}

// blockedReason returns the reason that decides about several rules: one for which trying
// again doesn't help, if there is one.
func blockedReason(blocked []finding) metrics.AdmissionReason {
	for _, f := range blocked {
		if rejections[f.reason].retryAfter == 0 {
			return f.reason
		}
	}
	if len(blocked) == 0 {
		return ""
	}
	return blocked[0].reason
}

func count(rules int) string {
	if rules == 1 {
		return "1 rule"
	}
	return fmt.Sprintf("%d rules", rules)
}

// unjudgedWarnings has one warning per rule, up to a limit.
func unjudgedWarnings(findings []finding) []string {
	var warnings []string
	for i, f := range findings {
		if i == maxShown {
			return append(warnings, fmt.Sprintf("dot-policy: admitted without being judged by %d more rules", len(findings)-i))
		}
		flagged := ""
		if isFlagged(f) {
			flagged = ", which it may violate"
		}
		warnings = append(warnings, limit(fmt.Sprintf("dot-policy: admitted without being judged by rule %q%s. Reason: %s",
			limit(f.rule.Name, maxNameShown), flagged, f.text), maxWarning))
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
