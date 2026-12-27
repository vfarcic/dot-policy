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

package crd

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/vfarcic/dot-policy/internal/kinds"
)

const (
	// maxCached is the number of schemas kept. A parsed schema can take megabytes,
	// and a cluster can have thousands. Audit needs one kind after the other.
	maxCached = 20
	// maxAge is how long a change of a CRD can go unnoticed.
	maxAge = 5 * time.Minute
	// maxReads is how many are read at the same time. The others wait here, and not for a
	// limit of the reader, whose error would look as if the API server didn't answer.
	maxReads = 4
)

// Cluster reads schemas from the CRDs in a cluster and keeps the ones used last.
// It is safe for concurrent use.
type Cluster struct {
	reader client.Reader
	mapper meta.RESTMapper
	now    func() time.Time
	reads  chan struct{}

	mu      sync.Mutex
	schemas map[schema.GroupVersionKind]*cached
}

// cached is a schema that was read or is being read.
type cached struct {
	ready  chan struct{} // closed when the fields below are set
	schema *apiextensionsv1.JSONSchemaProps
	err    error
	read   time.Time
	used   time.Time // guarded by Cluster.mu
}

// NewCluster returns a source of schemas. The reader should not keep CRDs in a cache
// of its own, because all of them together can take gigabytes, and it should have no limit
// on requests: there are never many.
func NewCluster(reader client.Reader, mapper meta.RESTMapper) *Cluster {
	return &Cluster{reader: reader, mapper: mapper, now: time.Now, reads: make(chan struct{}, maxReads), schemas: map[schema.GroupVersionKind]*cached{}}
}

// Schema returns nil without an error if no CRD defines the kind, as for built-in
// kinds.
func (c *Cluster) Schema(ctx context.Context, kind schema.GroupVersionKind) (*apiextensionsv1.JSONSchemaProps, error) {
	if kinds.IsBuiltIn(kind.GroupKind()) {
		return nil, nil
	}
	for {
		entry, mine := c.entry(kind)
		if mine {
			entry.schema, entry.err = c.fetch(ctx, kind)
			entry.read = c.now()
			if entry.err != nil {
				c.forget(kind, entry)
			}
			close(entry.ready)
			return entry.schema, entry.err
		}
		select {
		case <-entry.ready:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		switch {
		case entry.err != nil && (errors.Is(entry.err, context.Canceled) || errors.Is(entry.err, context.DeadlineExceeded)):
			continue // the one who read it gave up, which says nothing about the CRD
		case entry.err == nil && c.now().Sub(entry.read) > maxAge:
			c.forget(kind, entry)
			continue
		}
		return entry.schema, entry.err
	}
}

// entry returns the entry for kind. If it is mine, the caller has to fill it.
func (c *Cluster) entry(kind schema.GroupVersionKind) (entry *cached, mine bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.schemas[kind]
	if !ok {
		if len(c.schemas) >= maxCached {
			c.evict()
		}
		entry = &cached{ready: make(chan struct{})}
		c.schemas[kind] = entry
	}
	entry.used = c.now()
	return entry, !ok
}

func (c *Cluster) evict() {
	var oldest schema.GroupVersionKind
	var used time.Time
	for kind, entry := range c.schemas {
		if used.IsZero() || entry.used.Before(used) {
			oldest, used = kind, entry.used
		}
	}
	delete(c.schemas, oldest)
}

func (c *Cluster) forget(kind schema.GroupVersionKind, entry *cached) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.schemas[kind] == entry {
		delete(c.schemas, kind)
	}
}

func (c *Cluster) fetch(ctx context.Context, kind schema.GroupVersionKind) (*apiextensionsv1.JSONSchemaProps, error) {
	select {
	case c.reads <- struct{}{}:
		defer func() { <-c.reads }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	mapping, err := c.mapper.RESTMapping(kind.GroupKind(), kind.Version)
	if err != nil {
		return nil, fmt.Errorf("the CRD of %s couldn't be read: %w", kind.Kind, err)
	}
	var definition apiextensionsv1.CustomResourceDefinition
	err = c.reader.Get(ctx, client.ObjectKey{Name: mapping.Resource.GroupResource().String()}, &definition)
	if apierrors.IsNotFound(err) {
		return nil, nil // served by another API server, which has no CRDs
	}
	if err != nil {
		return nil, fmt.Errorf("the CRD of %s couldn't be read: %w", kind.Kind, err)
	}
	for _, version := range definition.Spec.Versions {
		if version.Name == kind.Version && version.Schema != nil {
			return version.Schema.OpenAPIV3Schema, nil
		}
	}
	return nil, fmt.Errorf("the CRD of %s doesn't have the version %s", kind.Kind, kind.Version)
}
