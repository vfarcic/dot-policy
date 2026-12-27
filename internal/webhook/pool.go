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
	"sync"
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
// one user can't keep the others' requests from being read.
type pool struct {
	size, perUser int64

	mu      sync.Mutex
	used    int64
	byUser  map[string]int64
	waiting *list.List // of *claim, first come, first served
}

type claim struct {
	user    string
	bytes   int64
	granted chan struct{}
}

func newPool(size, perUser int64) *pool {
	return &pool{size: size, perUser: perUser, byUser: map[string]int64{}, waiting: list.New()}
}

// acquire waits until the memory is there. It returns nil if ctx ends first. More than a
// user's share counts as all of it.
func (p *pool) acquire(ctx context.Context, user string, bytes int64) (release func()) {
	c := &claim{user: user, bytes: min(bytes, p.perUser), granted: make(chan struct{})}
	p.mu.Lock()
	element := p.waiting.PushBack(c)
	p.grant()
	p.mu.Unlock()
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
	return sync.OnceFunc(func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.giveBack(c)
	})
}

func (p *pool) giveBack(c *claim) {
	p.used -= c.bytes
	if p.byUser[c.user] -= c.bytes; p.byUser[c.user] == 0 {
		delete(p.byUser, c.user)
	}
	p.grant()
}

// grant serves those who wait. Who waits for others has a turn before those who came
// later, but who waits for their own share is passed by.
func (p *pool) grant() {
	for element := p.waiting.Front(); element != nil; {
		c, next := element.Value.(*claim), element.Next()
		if p.byUser[c.user]+c.bytes <= p.perUser {
			if p.used+c.bytes > p.size {
				return
			}
			p.used += c.bytes
			p.byUser[c.user] += c.bytes
			p.waiting.Remove(element)
			close(c.granted)
		}
		element = next
	}
}
