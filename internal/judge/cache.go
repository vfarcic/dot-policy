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
	"errors"
	"sync"
	"time"
	"unsafe"
)

type cacheKey [32]byte

// cache keeps the results used last, lets identical simultaneous requests share
// one judgment, and limits how many judgments run at the same time. It lives in
// memory: a restart empties it, and replicas don't share it.
type cache struct {
	size     int // 0 keeps nothing but still shares judgments in progress
	maxBytes int
	slots    chan struct{} // one per running judgment

	mu      sync.Mutex
	entries map[cacheKey]*list.Element
	recent  *list.List // of cacheEntry, most recently used first
	bytes   int        // of all entries
	flights map[cacheKey]*flight
}

type cacheEntry struct {
	key      cacheKey
	verdicts []Verdict
	bytes    int
}

// flight is a judgment that is waiting for a slot or running.
type flight struct {
	done     chan struct{}
	verdicts []Verdict // set before done is closed

	// Guarded by the cache's mu.
	callers int
	running bool
	abandon context.CancelFunc

	// expired says that the judgment ran out of time. Set before done is closed.
	expired bool
}

func newCache(size, maxBytes, maxConcurrent int) *cache {
	return &cache{
		size:     size,
		maxBytes: maxBytes,
		slots:    make(chan struct{}, maxConcurrent),
		entries:  map[cacheKey]*list.Element{},
		recent:   list.New(),
		flights:  map[cacheKey]*flight{},
	}
}

// do returns the verdicts for key, calling judge only if they are neither known
// nor being worked on. The verdicts are shared and must not be modified. err is
// ctx's.
//
// judge runs in its own goroutine with its own context, which ends at deadline, so
// that a caller who stops waiting doesn't take the answer away from the others. It
// must not panic. If no slot was free before the deadline, its context has already
// ended. If no caller was left before there was a slot, it isn't called.
//
// With aside, it doesn't need a slot.
//
// The deadline is the one of the caller who came first. If it ends the judgment, a
// caller with time left starts another one.
func (c *cache) do(ctx context.Context, key cacheKey, deadline time.Time, aside bool, judge func(context.Context) []Verdict) (
	verdicts []Verdict, cached bool, err error) {
	for {
		verdicts, cached, expired, err := c.join(ctx, key, deadline, aside, judge)
		if !expired || !time.Now().Before(deadline) {
			return verdicts, cached, err
		}
	}
}

// join is do for one judgment. expired says that it ran out of time.
func (c *cache) join(ctx context.Context, key cacheKey, deadline time.Time, aside bool, judge func(context.Context) []Verdict) (
	verdicts []Verdict, cached, expired bool, err error) {
	c.mu.Lock()
	if element, ok := c.entries[key]; ok {
		c.recent.MoveToFront(element)
		c.mu.Unlock()
		return element.Value.(cacheEntry).verdicts, true, false, nil
	}
	f, ok := c.flights[key]
	if !ok {
		judging, abandon := context.WithDeadline(context.WithoutCancel(ctx), deadline)
		f = &flight{done: make(chan struct{}), abandon: abandon}
		c.flights[key] = f
		go c.fly(judging, key, f, aside, judge)
	}
	f.callers++
	c.mu.Unlock()

	select {
	case <-f.done:
		return f.verdicts, false, f.expired, nil
	case <-ctx.Done():
		c.leave(key, f)
		return nil, false, false, ctx.Err()
	}
}

// has reports whether the verdicts are known or being worked on.
func (c *cache) has(key cacheKey) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, known := c.entries[key]
	_, flying := c.flights[key]
	return known || flying
}

func (c *cache) fly(ctx context.Context, key cacheKey, f *flight, aside bool, judge func(context.Context) []Verdict) {
	defer close(f.done)
	defer f.abandon()
	if !aside {
		select {
		case c.slots <- struct{}{}:
			defer func() { <-c.slots }()
		case <-ctx.Done():
		}
	}
	c.mu.Lock()
	abandoned := errors.Is(ctx.Err(), context.Canceled)
	f.running = !abandoned
	c.mu.Unlock()
	if abandoned {
		return // leave has already removed it
	}
	f.verdicts = judge(ctx)
	f.expired = errors.Is(ctx.Err(), context.DeadlineExceeded) && !cacheable(f.verdicts)
	c.finish(key, f)
}

// leave drops a judgment that hasn't started when its last caller is gone: nobody
// would see the answer that others wait and pay for.
func (c *cache) leave(key cacheKey, f *flight) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f.callers--
	if f.callers == 0 && !f.running {
		f.abandon()
		delete(c.flights, key) // the next caller must not join it
	}
}

func (c *cache) finish(key cacheKey, f *flight) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.flights[key] == f { // leave may have made room for another one
		delete(c.flights, key)
	}
	bytes := entryBytes(f.verdicts)
	if c.size == 0 || bytes > c.maxBytes || !cacheable(f.verdicts) {
		return
	}
	c.entries[key] = c.recent.PushFront(cacheEntry{key, f.verdicts, bytes})
	c.bytes += bytes
	for c.recent.Len() > c.size || c.bytes > c.maxBytes {
		oldest := c.recent.Remove(c.recent.Back()).(cacheEntry)
		delete(c.entries, oldest.key)
		c.bytes -= oldest.bytes
	}
}

// entryBytes estimates the memory an entry takes. Only judged verdicts are kept,
// so their Failure is empty.
func entryBytes(verdicts []Verdict) int {
	const entry = 300 // the key twice, the list element and the map's share
	bytes := entry
	for _, v := range verdicts {
		bytes += int(unsafe.Sizeof(v)) + len(v.Rule) + len(v.Explanation)
	}
	return bytes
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
