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

// Package served finds out which kinds of resources a cluster serves.
package served

import (
	"errors"
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"

	"github.com/vfarcic/dot-policy/internal/match"
)

// Kind is a kind of resource the cluster serves.
type Kind struct {
	GVK        schema.GroupVersionKind
	Resource   schema.GroupResource
	Namespaced bool
	HasStatus  bool // has the status subresource
}

// In returns what rules are matched with.
func (k Kind) In(namespace string) match.Resource {
	return match.Resource{
		Group: k.Resource.Group, Resource: k.Resource.Resource, Namespaced: k.Namespaced, Namespace: namespace,
	}
}

// Kinds is what discovery found.
type Kinds struct {
	Kinds []Kind // sorted
	// Failed are the groups that couldn't be discovered.
	Failed map[string]error
	// withStatus are the resources that have the status subresource, in each version.
	withStatus map[schema.GroupVersionResource]bool
}

// HasStatus reports whether the resource has the status subresource in this version.
func (k Kinds) HasStatus(r schema.GroupVersionResource) bool { return k.withStatus[r] }

// Find returns the kind of a resource.
func (k Kinds) Find(r schema.GroupResource) (Kind, bool) {
	i := slices.IndexFunc(k.Kinds, func(kind Kind) bool { return kind.Resource == r })
	if i < 0 {
		return Kind{}, false
	}
	return k.Kinds[i], true
}

// Discover lists every kind that can be listed, each in the version its group
// prefers. A group is left out completely if one of its versions failed: another
// version would look like a change of every object.
func Discover(d discovery.DiscoveryInterface) (Kinds, error) {
	found := Kinds{Failed: map[string]error{}, withStatus: map[schema.GroupVersionResource]bool{}}
	groups, lists, err := d.ServerGroupsAndResources()
	if partial, ok := errors.AsType[*discovery.ErrGroupDiscoveryFailed](err); ok {
		for version, err := range partial.Groups {
			found.Failed[version.Group] = err
		}
	} else if err != nil {
		return found, err
	}
	byVersion := map[string][]metav1.APIResource{}
	for _, list := range lists {
		byVersion[list.GroupVersion] = append(byVersion[list.GroupVersion], list.APIResources...)
	}
	for _, group := range groups {
		if found.Failed[group.Name] != nil {
			continue
		}
		versions := []string{group.PreferredVersion.Version}
		for _, version := range group.Versions {
			if !slices.Contains(versions, version.Version) {
				versions = append(versions, version.Version)
			}
		}
		done := map[string]bool{}
		for _, version := range versions {
			gv := schema.GroupVersion{Group: group.Name, Version: version}
			resources := byVersion[gv.String()]
			for _, r := range resources {
				if name, ok := strings.CutSuffix(r.Name, "/status"); ok {
					found.withStatus[gv.WithResource(name)] = true
				}
				if done[r.Name] || strings.Contains(r.Name, "/") || !slices.Contains(r.Verbs, "list") {
					continue
				}
				done[r.Name] = true
				found.Kinds = append(found.Kinds, Kind{
					GVK: gv.WithKind(r.Kind), Resource: gv.WithResource(r.Name).GroupResource(), Namespaced: r.Namespaced,
					HasStatus: slices.ContainsFunc(resources, func(s metav1.APIResource) bool { return s.Name == r.Name+"/status" }),
				})
			}
		}
	}
	slices.SortFunc(found.Kinds, func(a, b Kind) int { return strings.Compare(a.Resource.String(), b.Resource.String()) })
	return found, nil
}
