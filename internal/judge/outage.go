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

package judge

import (
	"sync"
	"time"
)

const (
	// remembered is how long a failure matters: longer than anybody waits for an answer.
	remembered = time.Minute
	// shortest is what counts: a failure at once keeps nobody waiting.
	shortest = remembered / 1000
)

// ProvesOutage reports whether the failure shows that the judges are down for everybody.
// Only the decision model can show it, because no manifest influences how long it takes.
// A manifest can make the LLM think until it runs out of time. A judge that was
// interrupted, because others used up the time, shows nothing either, and a rate limit only
// shows that somebody sent a lot.
func (f Failure) ProvesOutage() bool {
	return f.Component == ComponentDecisionModel && !f.Interrupted && (f.Reason == ReasonTimeout || f.Reason == ReasonUnavailable)
}

// Outages tells why there is a queue for a number of slots: because the judges are down,
// or because there is a lot to do.
type Outages struct {
	slots int

	mu     sync.Mutex
	failed []interval
}

type interval struct{ start, end time.Time }

// NewOutages returns the Outages for so many slots.
func NewOutages(slots int) *Outages { return &Outages{slots: slots} }

// Add records a failure that has just happened, if it proves an outage. It took a slot
// at start, or later if the judge was asked later.
func (o *Outages) Add(start time.Time, failure Failure) {
	now := time.Now()
	if asked := now.Add(-failure.Took); asked.After(start) {
		start = asked
	}
	if !failure.ProvesOutage() || now.Sub(start) < shortest {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	kept := o.failed[:0]
	for _, i := range o.failed {
		if now.Sub(i.end) < remembered {
			kept = append(kept, i)
		}
	}
	o.failed = append(kept, interval{start, now})
}

// Since reports whether at least half of the time of the slots since then was lost to
// judges that are down.
func (o *Outages) Since(since time.Time) bool {
	now := time.Now()
	o.mu.Lock()
	defer o.mu.Unlock()
	var lost time.Duration
	for _, i := range o.failed {
		if i.start.Before(since) {
			i.start = since
		}
		lost += max(0, i.end.Sub(i.start))
	}
	return lost > 0 && lost >= time.Duration(o.slots)*now.Sub(since)/2
}
