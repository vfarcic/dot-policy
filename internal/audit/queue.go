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
	"cmp"
	"hash/maphash"
	"slices"
	"time"

	"github.com/vfarcic/dot-policy/internal/served"
)

// candidate is an object that has to be judged. It is read again when it is its turn,
// so that waiting takes little memory.
type candidate struct {
	kind      served.Kind
	namespace string
	name      string
	id        uint64
	since     int64  // when it began to wait, in nanoseconds
	tie       uint32 // random
	tally     *tally
}

// queue decides whose turn it is. Every namespace gets one after the other, and within
// a namespace the object that has waited longest. Whoever creates or changes many
// objects, or objects that can't be judged, therefore delays only their own.
type queue struct {
	// limit is the number of candidates that can be judged. Some more are kept, because
	// some turn out not to need it.
	limit  int
	random func() uint32
	items  []candidate
}

const spareCandidates = 4 // times the limit

func (q *queue) add(c candidate) {
	c.tie = q.random()
	q.items = append(q.items, c)
	// Nobody who is dropped here would have had a turn: whatever comes later can only
	// push them further back.
	if keep := q.limit * spareCandidates; len(q.items) >= 2*keep {
		q.items = slices.Clone(q.fair()[:keep])
	}
}

// fair returns the candidates in the order in which they are judged.
func (q *queue) fair() []candidate {
	older := func(a, b candidate) int {
		return cmp.Or(cmp.Compare(a.since, b.since), cmp.Compare(a.tie, b.tie), cmp.Compare(a.id, b.id))
	}
	byNamespace := map[string][]candidate{}
	for _, c := range q.items {
		byNamespace[c.namespace] = append(byNamespace[c.namespace], c)
	}
	namespaces := make([][]candidate, 0, len(byNamespace))
	for _, waiting := range byNamespace {
		slices.SortFunc(waiting, older)
		namespaces = append(namespaces, waiting)
	}
	// If there are more namespaces than turns, the next audits get to the others.
	slices.SortFunc(namespaces, func(a, b []candidate) int { return older(a[0], b[0]) })
	order := make([]candidate, 0, len(q.items))
	for turn := 0; len(order) < len(q.items); turn++ {
		for _, waiting := range namespaces {
			if turn < len(waiting) {
				order = append(order, waiting[turn])
			}
		}
	}
	return order
}

// waiting remembers since when objects have waited, by ID, from one audit to the next.
// A restart forgets it. Chance then decides, so that a manager that restarts all the
// time doesn't start with the same objects every time.
type waiting map[uint64]int64

var idSeed = maphash.MakeSeed()

// objectID may be the same for two objects, which then only affects the order.
func objectID(k served.Kind, namespace, name string) uint64 {
	return maphash.Comparable(idSeed, [4]string{k.Resource.Group, k.Resource.Resource, namespace, name})
}

// since returns when the object began to wait: earlier if it is known, or else def.
func (w waiting) since(id uint64, def time.Time) int64 {
	if t, ok := w[id]; ok {
		return t
	}
	return def.UnixNano()
}
