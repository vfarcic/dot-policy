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
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/metrics"
)

// Rules in Audit mode warn at admission. The API server sends what they cover to an entry of
// its own, at the same time as to those that enforce, so they are judged in requests of their
// own and can't change what is rejected. It is only a service for whoever reads warnings:
// audit finds the violations anyway. So nothing here ever rejects, waits for a share or takes
// what enforcement may need, and whatever goes wrong, there is just no warning.

const (
	// warnTimeout is how long the API server waits for warnings. It asks all entries at the
	// same time, but answers after the last one, also if another has already rejected. So it
	// is the most that rules in Audit mode can add to a request.
	warnTimeout = 5 * time.Second
	// warnPerShare and warnInAll limit the judgments for warnings at the same time. They
	// have no place among those that the engine allows for enforcement and audit.
	warnPerShare = 2
	warnInAll    = 8
	// warnPause is how long there are no warnings after a provider's rate limit was reached:
	// what is left of it is for enforcement.
	warnPause = time.Minute
	// maxWarningsPerRule is for explanations that don't fit into one.
	maxWarningsPerRule = 2
)

// warner is what the judgments for warnings share.
type warner struct {
	slots chan struct{}
	// limited is when a judge last answered that a rate limit is reached, in nanoseconds.
	limited atomic.Int64
}

func newWarner() *warner { return &warner{slots: make(chan struct{}, warnInAll)} }

// saw remembers a rate limit.
func (w *warner) saw(result judge.Result) {
	for _, v := range result.Verdicts {
		if v.Failure.Reason == judge.ReasonRateLimited {
			w.limited.Store(time.Now().UnixNano())
		}
	}
}

// enter returns nil if there is no place for another judgment.
func (w *warner) enter(s *share) (leave func()) {
	if time.Since(time.Unix(0, w.limited.Load())) < warnPause {
		return nil
	}
	select {
	case s.warnings <- struct{}{}:
	default:
		return nil
	}
	select {
	case w.slots <- struct{}{}:
	default:
		<-s.warnings
		return nil
	}
	return sync.OnceFunc(func() {
		<-w.slots
		<-s.warnings
	})
}

// isAudited reports whether a rule warns at admission.
func isAudited(rule *policyv1alpha1.Rule) bool {
	return rule.Spec.Mode != policyv1alpha1.EnforceMode && rule.DeletionTimestamp == nil
}

// warn is run for rules in Audit mode. It takes what is free at once, or gives up.
func (s *submission) warn(ctx context.Context) (decision, error) {
	s.share = s.limits.join(&s.request.AdmissionRequest)
	defer s.limits.leave(s.share)
	leave := s.warner.enter(s.share)
	if leave == nil {
		return s.without(tooMany), nil
	}
	started := false
	defer func() {
		if !started { // or the judgment does it
			leave()
		}
	}()
	held := s.held.try(heldBytes(s.request.size))
	if held == nil {
		return s.without(tooMany), nil
	}
	defer held()
	release := s.work.try(workBytes(s.request.size))
	if release == nil {
		return s.without(tooMany), nil
	}
	defer release()

	object, _, d, err := s.read(ctx)
	if err != nil {
		return d, ignoreStop(err)
	}
	prepared, err := s.engine.Prepare(ctx, s.input(object))
	if err != nil {
		return decision{}, err
	}
	object.Content = nil
	release()

	paid := !prepared.Free()
	if paid && !s.share.bucket.takeSpare() {
		return s.without(tooMany), nil
	}
	started = true
	s.limits.stay(s.share)
	answer := make(chan judge.Result, 1)
	go func() {
		defer s.limits.leave(s.share)
		defer leave()
		// It goes on when the request is over: it is paid for, and the next try finds it.
		result := s.ask(context.WithoutCancel(ctx), prepared.JudgeAside)
		if paid && !isJudged(result) {
			s.share.bucket.giveBack()
		}
		answer <- result
	}()
	select {
	case result := <-answer:
		return s.decide(result), nil
	case <-ctx.Done():
		return s.gaveUp(ctx), nil
	}
}

// advise is conclude for rules in Audit mode. It never rejects.
func advise(violated, missing []finding) decision {
	switch {
	case len(violated) > 0:
		d := admit(metrics.AdmissionViolated)
		d.rules, d.warnings = namesOf(violated), violationWarnings(violated)
		return d
	case len(missing) > 0:
		return admit(missing[0].reason)
	}
	return admit(metrics.AdmissionComplies)
}

// violationWarnings has up to two warnings per rule, up to a limit. All of them, together with
// those of unjudgedWarnings, stay below what the API server accepts without cutting them.
func violationWarnings(violated []finding) []string {
	var warnings []string
	for i, f := range violated {
		if i == maxShown {
			return append(warnings, fmt.Sprintf("dot-policy: violates %d more rules (not enforced)", len(violated)-i))
		}
		name := limit(f.rule.Name, maxNameShown)
		first := fmt.Sprintf("dot-policy: violates rule %q (not enforced). ", name)
		if !f.verdict.ByClassifier {
			first += "A model explains: "
		}
		warnings = append(warnings, split(sentence(judge.OneLine(f.verdict.Explanation)), first,
			fmt.Sprintf("dot-policy: rule %q, continued: ", name))...)
	}
	return warnings
}

// split spreads a text over several warnings, each with a start of its own.
func split(text, first, next string) []string {
	var warnings []string
	start := first
	for {
		room := maxWarning - len([]rune(start))
		runes := []rune(text)
		if len(runes) <= room || len(warnings) == maxWarningsPerRule-1 {
			return append(warnings, start+limit(text, room))
		}
		end := room
		if space := strings.LastIndex(string(runes[:room]), " "); space > 0 {
			end = len([]rune(string(runes[:room])[:space]))
		}
		warnings = append(warnings, start+string(runes[:end])+" …")
		text, start = strings.TrimSpace(string(runes[end:])), next
	}
}
