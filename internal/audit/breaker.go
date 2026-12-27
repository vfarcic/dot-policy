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
	// maxFailures in one namespace, without an answer in between, pause that namespace.
	maxFailures = 5
	// maxFreshNamespaces with failures, without an answer in between, mean that a judge
	// is down. Namespaces that were part of a pause aren't fresh until they had no failure
	// for a day, whatever the judge answers meanwhile: a few manifests that never get an
	// answer would otherwise pause everything again and again. Without fresh ones,
	// maxNamespaces are needed.
	maxFreshNamespaces = 5
	maxNamespaces      = 20
	// minBackoff is the first pause. It doubles until a judge answers again.
	minBackoff = time.Minute
	// maxRetryDelay limits how long audit waits before it asks again about a
	// manifest that may be the reason why there was no answer.
	maxRetryDelay = 24 * time.Hour
)

// breaker stops asking judges that keep failing.
//
// A manifest can be why a judge fails, and one namespace can have many of those. Failures
// in one namespace therefore pause only that namespace. A judge counts as down, which
// pauses everything, when it fails in several namespaces without an answer in between.
type breaker struct {
	interval time.Duration // the longest pause

	mu     sync.Mutex
	judges map[judge.Component]*outage
	pause
}

// pause is a time in which no judge is asked. It doubles until a judge answers.
type pause struct {
	trips   int // in a row
	retryAt time.Time
	message string
}

func (p *pause) begin(now time.Time, longest time.Duration, component judge.Component, failure judge.Failure) {
	length := min(longest, minBackoff<<min(p.trips, 20))
	p.trips++
	p.retryAt = now.Add(length)
	p.message = fmt.Sprintf("the judges are not asked before %s, because the %s keeps failing (%s: %s)",
		p.retryAt.UTC().Format(time.RFC3339), component, failure.Reason, failure.Message)
}

// outage is what is known about the failures of one judge.
type outage struct {
	// namespaces have failures since the judge last answered about something in them, or
	// are known.
	namespaces map[string]*trouble
	// down says that the judge paused everything and hasn't answered since.
	down bool
	// inRow are the namespaces with failures since the judge last answered at all, or
	// since the last general pause. The value says whether they were fresh, that is
	// without failures before that pause, and fresh counts those.
	inRow map[string]bool
	fresh int
}

// trouble is about one namespace.
type trouble struct {
	pause
	failures int // since the last pause
	// known says that the namespace was already part of a pause. Its failures then
	// say little about whether the judge is down. Only forget ends it, because the same
	// namespace can have manifests that get an answer.
	known bool
	last  time.Time
}

func newBreaker(interval time.Duration) *breaker {
	return &breaker{interval: interval, judges: map[judge.Component]*outage{}}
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

// openFor is open for one namespace, and says until when. It ignores a general pause.
func (b *breaker) openFor(namespace string, now time.Time) (until time.Time, message string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, o := range b.judges {
		if t := o.namespaces[namespace]; t != nil && now.Before(t.retryAt) && t.retryAt.After(until) {
			until, message = t.retryAt, t.message
		}
	}
	return until, message
}

// observe learns from the verdicts of a judgment.
func (b *breaker) observe(namespace string, verdicts []judge.Verdict, now time.Time) {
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
		b.answered(component, namespace)
	}
	for component, failure := range failed {
		b.failed(component, namespace, failure, now)
	}
}

func (b *breaker) answered(component judge.Component, namespace string) {
	o := b.judges[component]
	if o == nil {
		return
	}
	if o.down {
		b.trips, o.down = 0, false
		for name := range o.namespaces { // what failed meanwhile says nothing about a namespace
			o.answered(name)
		}
	}
	o.answered(namespace)
	o.inRow, o.fresh = map[string]bool{}, 0
}

// answered ends the pause of a namespace.
func (o *outage) answered(namespace string) {
	t := o.namespaces[namespace]
	if t == nil {
		return
	}
	if !t.known {
		delete(o.namespaces, namespace)
		return
	}
	t.pause, t.failures = pause{}, 0
}

func (b *breaker) failed(component judge.Component, namespace string, failure judge.Failure, now time.Time) {
	o := b.judges[component]
	if o == nil {
		o = &outage{namespaces: map[string]*trouble{}, inRow: map[string]bool{}}
		b.judges[component] = o
	}
	t := o.namespaces[namespace]
	if t == nil {
		t = &trouble{}
		o.namespaces[namespace] = t
	}
	if now.Before(b.retryAt) || now.Before(t.retryAt) {
		return // it was asked before the pause began
	}
	t.last = now
	if _, counted := o.inRow[namespace]; !counted {
		o.inRow[namespace] = !t.known
		if !t.known {
			o.fresh++
		}
	}
	if o.fresh >= maxFreshNamespaces || len(o.inRow) >= maxNamespaces {
		b.begin(now, b.interval, component, failure)
		o.down = true
		for name := range o.inRow {
			o.namespaces[name].known, o.namespaces[name].failures = true, 0
		}
		o.inRow, o.fresh = map[string]bool{}, 0
		return
	}
	// One failure isn't enough, because it could be the manifest's fault. While the judge
	// seems to be down, it is, or else a long outage would cost many requests.
	if t.failures++; t.failures >= maxFailures || o.down {
		t.begin(now, b.interval, component, failure)
		t.known, t.failures = true, 0
	}
}

// remaining returns how long no judge may be asked about anything.
func (b *breaker) remaining(now time.Time) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	return max(0, b.retryAt.Sub(now))
}

// forget drops namespaces without failures for a long time. They can count as fresh again,
// and those that were deleted don't stay in memory.
func (b *breaker) forget(now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, o := range b.judges {
		for name, t := range o.namespaces {
			if now.Sub(t.last) > max(day, 2*b.interval) {
				delete(o.namespaces, name)
				if o.inRow[name] {
					o.fresh--
				}
				delete(o.inRow, name)
			}
		}
	}
}

// isModel is false for the engine and for CRD schemas. A pause wouldn't help them, and no
// answer would ever say that they work again.
func isModel(c judge.Component) bool {
	return c == judge.ComponentDecisionModel || c == judge.ComponentLLM
}

// systemic reports whether the reason is likely to affect every manifest.
func systemic(reason judge.Reason) bool {
	switch reason {
	case judge.ReasonUnavailable, judge.ReasonRateLimited, judge.ReasonRejected, judge.ReasonTimeout:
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
