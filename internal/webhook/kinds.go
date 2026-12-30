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
	"sync"
	"time"

	"github.com/go-logr/logr"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"

	"github.com/vfarcic/dot-policy/internal/kinds"
	"github.com/vfarcic/dot-policy/internal/served"
)

const (
	// maxKindAge is how long a change of a CRD's status subresource can go unnoticed.
	maxKindAge = time.Minute
	// minKindAge limits how often an unknown kind causes a discovery, also if it fails.
	minKindAge = 5 * time.Second
	// maxKindWait is how long a request waits for a discovery. Without an answer it is
	// judged with what its content says.
	maxKindWait = 2 * time.Second
)

// kindCache knows the scope of resources and whether they have the status
// subresource. Requests don't say.
type kindCache struct {
	discovery discovery.DiscoveryInterface
	log       logr.Logger

	mu      sync.Mutex
	kinds   served.Kinds
	read    time.Time // when it last worked
	running *kindDiscovery
	started time.Time // the last one
}

type kindDiscovery struct{ done chan struct{} }

func (c *kindCache) find(ctx context.Context, gvk schema.GroupVersionKind, r schema.GroupResource) (served.Kind, bool) {
	if kind, ok := kinds.BuiltIn(gvk); ok && kind.Resource == r.Resource {
		return served.Kind{GVK: gvk, Resource: r, Namespaced: kind.Namespaced, HasStatus: kind.HasStatus}, true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	kind, ok := c.known(gvk, r)
	if age := time.Since(c.read); ok && age < maxKindAge || !ok && age < minKindAge {
		return kind, ok
	}
	if c.running == nil {
		if time.Since(c.started) < minKindAge {
			return kind, ok // it has just failed
		}
		c.running, c.started = &kindDiscovery{make(chan struct{})}, time.Now()
		go c.discover(c.running)
	}
	running, wait := c.running, time.Until(c.started.Add(maxKindWait))
	c.mu.Unlock()
	select {
	case <-running.done:
	case <-time.After(wait):
	case <-ctx.Done():
	}
	c.mu.Lock()
	return c.known(gvk, r)
}

// known needs the lock. The status subresource can differ between versions.
func (c *kindCache) known(gvk schema.GroupVersionKind, r schema.GroupResource) (served.Kind, bool) {
	kind, ok := c.kinds.Find(r)
	if ok {
		kind.HasStatus = c.kinds.HasStatus(r.WithVersion(gvk.Version))
	}
	return kind, ok
}

func (c *kindCache) discover(d *kindDiscovery) {
	defer close(d.done)
	found, err := served.Discover(c.discovery)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.running = nil
	if err != nil {
		c.log.Info("Could not discover the kinds, using what is known", "error", err.Error())
		return
	}
	c.kinds, c.read = found, time.Now()
}
