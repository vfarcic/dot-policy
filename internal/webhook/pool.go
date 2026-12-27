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
	"container/list"
	"context"
	"maps"
	"sync"
	"time"
)

const (
	// workMemory is for reading and preparing manifests, which takes a moment. It isn't
	// held while the judges work. heldMemory is what requests keep until they are answered.
	// TestMemory measures what they really take. The rest of the container's limit, see
	// config/manager/manager.yaml, is for audit, caches and garbage.
	workMemory = 160 << 20
	heldMemory = 48 << 20

	// maxPrepared is what preparing the worst manifest takes that isn't too big to judge.
	maxPrepared = 64 << 20
	// preparedFactor is what a manifest takes at most, compared to its size. Lists of small
	// lists take the most.
	preparedFactor = 1000
	// tokenFactor is for a request that is only read, such as one long string.
	tokenFactor = 5

	minHeld = 16 << 10
	maxHeld = 512 << 10
)

// workBytes returns the memory that it takes to read and prepare a request of that size.
func workBytes(size int64) int64 {
	return max(tokenFactor*size, min(preparedFactor*size, maxPrepared))
}

// heldBytes returns the memory that a request takes while it waits for the judges.
func heldBytes(size int64) int64 { return min(max(2*size, minHeld), maxHeld) }

// pool is memory that requests share. Nobody gets more than their share of it, so that
// one user can't keep the others' requests from being read. What becomes free goes to
// those who use the least, and small requests don't wait for big ones.
type pool struct {
	size, perUser int64

	mu     sync.Mutex
	used   int64
	small  int64 // the part of used that small claims have
	byUser map[string]int64
	// waiting has the *claims in the order in which they came.
	waiting *list.List
	// lastTurn says when a user was served last, for as long as it can matter.
	lastTurn map[string]time.Time
	swept    time.Time
}

// turnsKept is longer than anybody waits. After that, a user is as good as a new one.
const turnsKept = time.Minute

// isSmall says which claims can pass big ones. There is always room left for one.
func (p *pool) isSmall(c *claim) bool { return c.bytes <= p.size/10 }

// smallWhileBigWait is what small claims get together while a big one waits, so that it
// has a turn too: the biggest is half of the pool.
func (p *pool) smallWhileBigWait() int64 { return p.size / 4 }

type claim struct {
	user    string
	bytes   int64
	granted chan struct{}
}

func newPool(size, perUser int64) *pool {
	return &pool{size: size, perUser: perUser, byUser: map[string]int64{}, waiting: list.New(), lastTurn: map[string]time.Time{}}
}

// acquire waits until the memory is there. It returns nil if ctx ends first. More than a
// user's share counts as all of it.
func (p *pool) acquire(ctx context.Context, user string, bytes int64) (release func()) {
	c := &claim{user: user, bytes: min(bytes, p.perUser), granted: make(chan struct{})}
	p.mu.Lock()
	element := p.waiting.PushBack(c)
	p.grant()
	p.mu.Unlock()
	release = sync.OnceFunc(func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.giveBack(c)
	})
	select {
	case <-c.granted: // without looking at ctx, so that it doesn't depend on chance
		return release
	default:
	}
	select {
	case <-c.granted:
	case <-ctx.Done():
		p.mu.Lock()
		defer p.mu.Unlock()
		select {
		case <-c.granted: // at the same moment
			p.giveBack(c)
		default:
			p.waiting.Remove(element)
			p.grant() // it may have been in the way
		}
		return nil
	}
	return release
}

// warningsUser is whom memory for warnings counts for. No user has this name.
const warningsUser = "warnings"

// try is acquire for warnings. It takes only what nobody waits for, and leaves half of the
// memory to others.
func (p *pool) try(bytes int64) (release func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c := &claim{user: warningsUser, bytes: bytes}
	if p.waiting.Len() > 0 || p.used+c.bytes > p.size/2 {
		return nil
	}
	p.take(c)
	return sync.OnceFunc(func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.giveBack(c)
	})
}

func (p *pool) take(c *claim) {
	p.used += c.bytes
	p.byUser[c.user] += c.bytes
	if p.isSmall(c) {
		p.small += c.bytes
	}
}

func (p *pool) giveBack(c *claim) {
	p.used -= c.bytes
	if p.isSmall(c) {
		p.small -= c.bytes
	}
	if p.byUser[c.user] -= c.bytes; p.byUser[c.user] == 0 {
		delete(p.byUser, c.user)
	}
	p.grant()
}

// grant serves those who wait, until nothing fits any more.
func (p *pool) grant() {
	for {
		var element *list.Element
		small, big := p.next()
		switch {
		case small != nil && p.used+small.Value.(*claim).bytes <= p.size &&
			(big == nil || p.small+small.Value.(*claim).bytes <= p.smallWhileBigWait()):
			element = small
		case big != nil && p.used+big.Value.(*claim).bytes <= p.size-p.size/10:
			element = big
		default:
			return
		}
		c := p.waiting.Remove(element).(*claim)
		p.take(c)
		p.served(c.user)
		close(c.granted)
	}
}

// served remembers whose turn it was, and forgets the old ones once in a while.
func (p *pool) served(user string) {
	now := time.Now()
	p.lastTurn[user] = now
	if now.Sub(p.swept) < turnsKept {
		return
	}
	p.swept = now
	maps.DeleteFunc(p.lastTurn, func(_ string, last time.Time) bool { return now.Sub(last) >= turnsKept })
}

// next returns the small and the big claim whose turn it is: of the user who has the
// least, of those the one whose last turn is longest ago, and then the one that came first.
// Without the second, whoever has just given memory back would be equal to everybody else,
// and a long queue would stay ahead of those who come later. Users who have to wait for
// their own share aren't in anybody's way.
func (p *pool) next() (small, big *list.Element) {
	for element := p.waiting.Front(); element != nil; element = element.Next() {
		c := element.Value.(*claim)
		if p.byUser[c.user]+c.bytes > p.perUser {
			continue
		}
		best := &big
		if p.isSmall(c) {
			best = &small
		}
		if *best == nil || p.isBefore(c.user, (*best).Value.(*claim).user) {
			*best = element
		}
	}
	return small, big
}

// isBefore reports whether it is a's turn rather than b's.
func (p *pool) isBefore(a, b string) bool {
	if p.byUser[a] != p.byUser[b] {
		return p.byUser[a] < p.byUser[b]
	}
	return p.lastTurn[a].Before(p.lastTurn[b])
}
