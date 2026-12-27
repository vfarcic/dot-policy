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

// Package kinds knows the resources Kubernetes itself serves, so that manifests
// can be matched with rules without a cluster.
package kinds

import (
	_ "embed"
	"strings"
	"sync"

	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Kind is what a manifest doesn't say about its resource.
type Kind struct {
	// Resource is the lowercase plural name.
	Resource   string
	Namespaced bool
	// HasStatus says that the resource has the status subresource.
	HasStatus bool
}

// The columns are apiVersion, kind, resource, scope and, where there is one, the
// status subresource. TestBuiltIn compares them with a real API server that serves
// every version, and writes them with `make kinds`.
//
//go:embed builtin.txt
var table string

const (
	clusterScope    = "Cluster"
	namespacedScope = "Namespaced"
	statusColumn    = "status"
)

var builtIn = sync.OnceValue(func() map[schema.GroupVersionKind]Kind {
	kinds := map[schema.GroupVersionKind]Kind{}
	for line := range strings.Lines(table) {
		columns := strings.Fields(line)
		kinds[schema.FromAPIVersionAndKind(columns[0], columns[1])] = Kind{
			Resource:   columns[2],
			Namespaced: columns[3] == namespacedScope,
			HasStatus:  len(columns) > 4,
		}
	}
	return kinds
})

var builtInGroupKinds = sync.OnceValue(func() map[schema.GroupKind]bool {
	kinds := map[schema.GroupKind]bool{}
	for gvk := range builtIn() {
		kinds[gvk.GroupKind()] = true
	}
	return kinds
})

var builtInGroups = sync.OnceValue(func() map[string]bool {
	groups := map[string]bool{}
	for gvk := range builtIn() {
		groups[gvk.Group] = true
	}
	return groups
})

// IsBuiltInGroup reports whether Kubernetes serves the group, which is empty for the
// core group.
func IsBuiltInGroup(group string) bool { return builtInGroups()[group] }

// IsBuiltIn reports whether Kubernetes serves the kind in any version.
func IsBuiltIn(kind schema.GroupKind) bool { return builtInGroupKinds()[kind] }

// BuiltIn returns false for a kind that Kubernetes doesn't serve.
func BuiltIn(gvk schema.GroupVersionKind) (Kind, bool) {
	kind, ok := builtIn()[gvk]
	return kind, ok
}
