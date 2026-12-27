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
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/go-logr/logr"
	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/match"
)

const (
	// syncCheck is how often a request looks whether the exemptions have been read.
	syncCheck = 50 * time.Millisecond
	// followRetry is how long to wait when the API server can't be reached.
	followRetry = time.Second
)

// exemptions is the index of the exemptions in the manager's cache. Listing them for every
// request would let whoever writes many of them slow down everybody. It is told about every
// change by the cache, whose objects it shares.
type exemptions struct {
	mu     sync.RWMutex
	synced func() bool // whether it knows all that existed when it started
	index  match.Exemptions
	// known has what is in the index. A deletion can come with another object than the one
	// that was added, and with other content.
	known map[client.ObjectKey]*policyv1alpha1.Exemption
}

func newExemptions() *exemptions {
	return &exemptions{
		synced: func() bool { return false }, index: match.Exemptions{}, known: map[client.ObjectKey]*policyv1alpha1.Exemption{},
	}
}

// follower makes the manager start an index with its cache, on every replica. It tries again
// until the API server answers: after a restart of all nodes, that can take minutes, and a
// manager that exits meanwhile is started again later and later.
type follower struct {
	exemptions *exemptions
	cache      cache.Informers
	log        logr.Logger
}

// NeedLeaderElection is for the manager.
func (follower) NeedLeaderElection() bool { return false }

// Start is for the manager.
func (f follower) Start(ctx context.Context) error {
	for logged := false; ; {
		err := f.exemptions.follow(ctx, f.cache)
		if err == nil || ctx.Err() != nil {
			return nil
		}
		if !logged {
			f.log.Error(err, "Could not read the exemptions, trying again until it works")
			logged = true
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(followRetry):
		}
	}
}

// follow makes the cache report every exemption.
func (x *exemptions) follow(ctx context.Context, c cache.Informers) error {
	informer, err := c.GetInformer(ctx, &policyv1alpha1.Exemption{})
	if err != nil {
		return err
	}
	registration, err := informer.AddEventHandler(toolscache.ResourceEventHandlerFuncs{
		AddFunc:    x.set,
		UpdateFunc: func(_, updated any) { x.set(updated) },
		DeleteFunc: x.remove,
	})
	if err != nil {
		return err
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	x.synced = registration.HasSynced
	return nil
}

func (x *exemptions) set(object any) {
	e, ok := object.(*policyv1alpha1.Exemption)
	if !ok {
		return
	}
	x.replace(client.ObjectKeyFromObject(e), e)
}

func (x *exemptions) remove(object any) {
	if missed, ok := object.(toolscache.DeletedFinalStateUnknown); ok {
		object = missed.Obj
	}
	if e, ok := object.(*policyv1alpha1.Exemption); ok {
		x.replace(client.ObjectKeyFromObject(e), nil)
	}
}

// replace takes nil for an exemption that was deleted.
func (x *exemptions) replace(key client.ObjectKey, e *policyv1alpha1.Exemption) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if old := x.known[key]; old != nil {
		x.index.Remove(old)
		delete(x.known, key)
	}
	if e != nil {
		x.index.Add(e)
		x.known[key] = e
	}
}

func (x *exemptions) isSynced() bool {
	x.mu.RLock()
	defer x.mu.RUnlock()
	return x.synced()
}

// wait returns when the exemptions that existed at the start are known. Without them, what
// they cover would be rejected.
func (x *exemptions) wait(ctx context.Context) error {
	for !x.isSynced() {
		select {
		case <-ctx.Done():
			return errors.Join(errors.New("the cache isn't ready"), ctx.Err())
		case <-time.After(syncCheck):
		}
	}
	return nil
}

// without removes the rules that don't apply to the resource with this name.
func (x *exemptions) without(rules []*policyv1alpha1.Rule, r match.Resource, name string, now time.Time) []*policyv1alpha1.Rule {
	x.mu.RLock()
	defer x.mu.RUnlock()
	found := x.index.Find(rules, r, name, now)
	return slices.DeleteFunc(rules, func(rule *policyv1alpha1.Rule) bool { return found[rule.Name] != nil })
}
