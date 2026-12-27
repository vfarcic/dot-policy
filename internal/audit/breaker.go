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

package audit

import (
	"fmt"
	"sync"
	"time"

	"github.com/vfarcic/dot-policy/internal/judge"
)

const (
	// maxFailures in a row stop an audit from asking the judges.
	maxFailures = 5
	// minBackoff is the pause after that. It doubles until a judge answers again.
	minBackoff = time.Minute
	// maxRetryDelay limits how long audit waits before it asks again about a
	// manifest that may be the reason why there was no answer.
	maxRetryDelay = 24 * time.Hour
)

// breaker stops asking judges that keep failing.
type breaker struct {
	interval time.Duration // the longest pause

	mu       sync.Mutex
	failures map[judge.Component]int // in a row
	tripped  judge.Component         // the judge that has to answer before it closes
	trips    int                     // in a row
	retryAt  time.Time
	message  string
}

// open returns why no judge may be asked now, or an empty string.
func (b *breaker) open(now time.Time) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if now.Before(b.retryAt) {
		return b.message
	}
	return ""
}

// observe learns from the verdicts of a judgment.
func (b *breaker) observe(verdicts []judge.Verdict, now time.Time) {
	answered := map[judge.Component]bool{}
	failed := map[judge.Component]judge.Failure{}
	for _, v := range verdicts {
		if v.Scored {
			answered[judge.ComponentDecisionModel] = true
		}
		switch {
		case v.Outcome == judge.Violated || v.Outcome == judge.Overturned:
			answered[judge.ComponentLLM] = true
		case v.Outcome == judge.CouldNotJudge && systemic(v.Failure.Reason) && isModel(v.Failure.Component):
			failed[v.Failure.Component] = v.Failure
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for component := range answered {
		b.failures[component] = 0
		if b.tripped == component {
			b.tripped, b.trips = "", 0
		}
	}
	for component, failure := range failed {
		if now.Before(b.retryAt) {
			continue // it was asked before the pause began
		}
		// Also after a pause, one failure isn't enough: it could be the manifest's fault.
		if b.failures[component]++; b.failures[component] < maxFailures {
			continue
		}
		pause := min(b.interval, minBackoff<<min(b.trips, 20))
		b.trips++
		b.tripped, b.retryAt, b.failures[component] = component, now.Add(pause), 0
		b.message = fmt.Sprintf("the judges are not asked before %s, because the %s keeps failing (%s: %s)",
			b.retryAt.UTC().Format(time.RFC3339), component, failure.Reason, failure.Message)
	}
}

// pause returns how long no judge may be asked.
func (b *breaker) pause(now time.Time) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	return max(0, b.retryAt.Sub(now))
}

// isModel is false for the engine and for CRD schemas. A pause wouldn't help them, and no
// answer would ever say that they work again.
func isModel(c judge.Component) bool {
	return c == judge.ComponentDecisionModel || c == judge.ComponentLLM
}

// systemic reports whether the reason is likely to affect every manifest.
func systemic(reason judge.Reason) bool {
	switch reason {
	case judge.ReasonUnavailable, judge.ReasonRejected, judge.ReasonTimeout:
		return true
	}
	return false
}

// retryDelay is how long a manifest that couldn't be judged isn't sent again. It
// grows, so that a few manifests that never get an answer don't use up the limit or
// keep a judge from being asked about others.
func retryDelay(reason string, attempts int, interval time.Duration) time.Duration {
	limit := maxRetryDelay
	if systemic(judge.Reason(reason)) {
		limit = interval / 2
	}
	return min(limit, minBackoff<<min(max(attempts-1, 0), 20))
}
