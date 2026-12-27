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
	"container/list"
	"context"
	"sync"
)

type cacheKey [32]byte

// cache keeps the results used last, and lets identical simultaneous requests
// share one judgment. It lives in memory: a restart empties it, and replicas
// don't share it.
type cache struct {
	size int // 0 keeps nothing but still shares judgments in progress

	mu      sync.Mutex
	entries map[cacheKey]*list.Element
	recent  *list.List // of cacheEntry, most recently used first
	flights map[cacheKey]*flight
}

type cacheEntry struct {
	key      cacheKey
	verdicts []Verdict
}

type flight struct {
	done     chan struct{}
	verdicts []Verdict // set before done is closed
}

func newCache(size int) *cache {
	return &cache{
		size:    size,
		entries: map[cacheKey]*list.Element{},
		recent:  list.New(),
		flights: map[cacheKey]*flight{},
	}
}

// do returns the verdicts for key, calling judge only if they are neither known
// nor being worked on. judge runs in its own goroutine, so that a caller who
// stops waiting doesn't take the answer away from the others. It must not panic.
// The verdicts are shared and must not be modified. err is ctx's.
func (c *cache) do(ctx context.Context, key cacheKey, judge func() []Verdict) (verdicts []Verdict, cached bool, err error) {
	c.mu.Lock()
	if element, ok := c.entries[key]; ok {
		c.recent.MoveToFront(element)
		c.mu.Unlock()
		return element.Value.(cacheEntry).verdicts, true, nil
	}
	f, ok := c.flights[key]
	if !ok {
		f = &flight{done: make(chan struct{})}
		c.flights[key] = f
		go func() {
			f.verdicts = judge()
			c.finish(key, f.verdicts)
			close(f.done)
		}()
	}
	c.mu.Unlock()

	select {
	case <-f.done:
		return f.verdicts, false, nil
	case <-ctx.Done():
		return nil, false, ctx.Err()
	}
}

func (c *cache) finish(key cacheKey, verdicts []Verdict) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.flights, key)
	if c.size == 0 || !cacheable(verdicts) {
		return
	}
	c.entries[key] = c.recent.PushFront(cacheEntry{key, verdicts})
	if c.recent.Len() > c.size {
		oldest := c.recent.Remove(c.recent.Back()).(cacheEntry)
		delete(c.entries, oldest.key)
	}
}

// cacheable is false unless every rule was judged.
func cacheable(verdicts []Verdict) bool {
	for _, v := range verdicts {
		if !v.Outcome.Complies() && v.Outcome != Violated {
			return false
		}
	}
	return true
}
