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
	"sync"
	"time"
)

// followUps decides when an audit follows after something was admitted without being judged.
// Everybody who may write something that a rule covers can cause that, for example with a
// manifest that is too big, and an audit reads all that the rules cover. So the first one
// follows soon, and while it goes on, there is one in a while.
type followUps struct {
	mu   sync.Mutex
	last time.Time // when the last one was or is due
}

// ask returns how long to wait for an audit after something was admitted now, or at earliest
// if that is later.
func (f *followUps) ask(now, earliest time.Time) time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	soon := now.Add(followUpTime)
	if earliest.After(soon) {
		soon = earliest
	}
	// One that is due earlier may not see what was admitted, or what is admitted before the
	// webhook tells about it again.
	if f.last.Before(soon) {
		if next := f.last.Add(followUpPause); next.After(soon) {
			soon = next
		}
		f.last = soon
	}
	return f.last.Sub(now)
}

// limit returns next, or the time until the next audit that was asked for. The queue only
// remembers the first of several times.
func (f *followUps) limit(next time.Duration, now time.Time) time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	if due := f.last.Sub(now); due > 0 && due < next {
		return due
	}
	return next
}
