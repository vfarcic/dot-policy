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
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// definitions serves a CRD for every kind in example.com.
type definitions struct {
	client.Reader
	reads atomic.Int32
	err   error
	block chan struct{} // if set, reads wait until it is closed
	// fields is the number of fields of every schema.
	fields int
}

func (d *definitions) Get(_ context.Context, key client.ObjectKey, object client.Object, _ ...client.GetOption) error {
	d.reads.Add(1)
	if d.block != nil {
		<-d.block
	}
	if d.err != nil {
		return d.err
	}
	if !strings.HasSuffix(key.Name, ".example.com") {
		return apierrors.NewNotFound(schema.GroupResource{Resource: "customresourcedefinitions"}, key.Name)
	}
	object.(*apiextensionsv1.CustomResourceDefinition).Spec.Versions = []apiextensionsv1.CustomResourceDefinitionVersion{{
		Name: "v1", Schema: &apiextensionsv1.CustomResourceValidation{
			OpenAPIV3Schema: &apiextensionsv1.JSONSchemaProps{Description: key.Name},
		},
	}}
	if d.fields > 0 {
		object.(*apiextensionsv1.CustomResourceDefinition).Spec.Versions[0].Schema.OpenAPIV3Schema.Properties = properties(d.fields)
	}
	return nil
}

func properties(fields int) map[string]apiextensionsv1.JSONSchemaProps {
	p := map[string]apiextensionsv1.JSONSchemaProps{}
	for i := range fields {
		p[fmt.Sprint("field", i)] = apiextensionsv1.JSONSchemaProps{Type: "string", Description: fmt.Sprint("The field number ", i)}
	}
	return p
}

// TestClusterMemory: the cache has a limit in bytes, because a schema can have very many
// fields.
func TestClusterMemory(t *testing.T) {
	const fields = 10_000
	heap := func() int {
		var stats runtime.MemStats
		runtime.GC()
		runtime.GC()
		runtime.ReadMemStats(&stats)
		return int(stats.HeapAlloc)
	}
	before := heap()
	s := &apiextensionsv1.JSONSchemaProps{Properties: properties(fields)}
	takes, estimate := heap()-before, memoryOf(s)
	runtime.KeepAlive(s)
	if estimate < takes*2/3 || estimate > takes*3/2 {
		t.Errorf("a schema takes %d bytes, estimated %d", takes, estimate)
	}

	d := &definitions{fields: fields}
	c := newCluster(d)
	for round := range 2 {
		for i := range maxCached {
			if got, err := c.Schema(t.Context(), exampleKind(i)); err != nil || len(got.Properties) != fields {
				t.Fatalf("%d: %v", i, err)
			}
			total := 0
			for _, entry := range c.schemas {
				total += entry.bytes
			}
			if c.bytes != total || total > maxCachedBytes || c.schemas[exampleKind(i)] == nil {
				t.Fatalf("round %d, kind %d: %d bytes, counted %d", round, i, total, c.bytes)
			}
		}
	}
	if want := maxCachedBytes / estimate; len(c.schemas) != want {
		t.Errorf("%d schemas are cached, want %d", len(c.schemas), want)
	}

	// Bigger than the limit: it works, and doesn't stay.
	d.fields = 6 * fields
	for i := range 2 {
		if got, err := c.Schema(t.Context(), exampleKind(maxCached+i)); err != nil || len(got.Properties) != d.fields || len(c.schemas) != 1 {
			t.Errorf("%d schemas, %v", len(c.schemas), err)
		}
	}
	c.forget(exampleKind(maxCached+1), c.schemas[exampleKind(maxCached+1)])
	if c.bytes != 0 {
		t.Errorf("%d bytes are left", c.bytes)
	}
}

func exampleKind(i int) schema.GroupVersionKind {
	return schema.GroupVersionKind{Group: "example.com", Version: "v1", Kind: fmt.Sprintf("K%d", i)}
}

func newCluster(d *definitions) *Cluster {
	mapper := meta.NewDefaultRESTMapper(nil)
	for i := range maxCached + 5 {
		mapper.Add(exampleKind(i), meta.RESTScopeNamespace)
	}
	mapper.Add(schema.GroupVersionKind{Group: "aggregated.io", Version: "v1", Kind: "A"}, meta.RESTScopeNamespace)
	return NewCluster(d, mapper)
}

// TestClusterQueue: whoever asks for many kinds at once has to wait, and an error must say
// that the time is over, not that the API server doesn't answer.
func TestClusterQueue(t *testing.T) {
	d := &definitions{block: make(chan struct{})}
	c := newCluster(d)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	var wg sync.WaitGroup
	for i := range maxReads {
		wg.Go(func() {
			if _, err := c.Schema(t.Context(), exampleKind(i)); err != nil {
				t.Error(err)
			}
		})
	}
	for len(c.reads) < maxReads {
		time.Sleep(time.Millisecond)
	}
	if _, err := c.Schema(ctx, exampleKind(maxReads)); !errors.Is(err, context.DeadlineExceeded) || d.reads.Load() > maxReads {
		t.Errorf("err = %v after %d reads", err, d.reads.Load())
	}
	close(d.block)
	wg.Wait()
}

func TestClusterReadsOnce(t *testing.T) {
	d := &definitions{}
	c := newCluster(d)
	now := time.Now()
	c.now = func() time.Time { return now }
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			got, err := c.Schema(t.Context(), exampleKind(1))
			if err != nil || got == nil || got.Description != "k1s.example.com" {
				t.Errorf("schema = %+v, %v", got, err)
			}
		})
	}
	wg.Wait()
	if d.reads.Load() != 1 {
		t.Errorf("%d reads", d.reads.Load())
	}
	now = now.Add(maxAge + time.Second)
	if _, err := c.Schema(t.Context(), exampleKind(1)); err != nil || d.reads.Load() != 2 {
		t.Errorf("after maxAge: %d reads, %v", d.reads.Load(), err)
	}
}

func TestClusterWithoutCRD(t *testing.T) {
	d := &definitions{}
	c := newCluster(d)
	for kind, reads := range map[schema.GroupVersionKind]int32{
		{Version: "v1", Kind: "ConfigMap"}:                 0,
		{Group: "aggregated.io", Version: "v1", Kind: "A"}: 1,
	} {
		d.reads.Store(0)
		if got, err := c.Schema(t.Context(), kind); got != nil || err != nil || d.reads.Load() != reads {
			t.Errorf("%s: %v, %v, %d reads", kind, got, err, d.reads.Load())
		}
	}
	missing := exampleKind(2)
	missing.Version = "v2"
	if _, err := c.Schema(t.Context(), missing); err == nil {
		t.Error("no error for an unknown version")
	}
}

func TestClusterForgetsErrorsAndOldSchemas(t *testing.T) {
	d := &definitions{err: errors.New("down")}
	c := newCluster(d)
	if _, err := c.Schema(t.Context(), exampleKind(0)); err == nil || !strings.Contains(err.Error(), "down") {
		t.Errorf("err = %v", err)
	}
	d.err = nil
	for i := range maxCached + 5 {
		if got, err := c.Schema(t.Context(), exampleKind(i)); got == nil || err != nil {
			t.Fatalf("%d: %v, %v", i, got, err)
		}
	}
	if len(c.schemas) != maxCached {
		t.Errorf("%d schemas are cached", len(c.schemas))
	}
}
