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

package served

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
)

type fakeDiscovery struct{ discovery.DiscoveryInterface }

func (fakeDiscovery) ServerGroupsAndResources() ([]*metav1.APIGroup, []*metav1.APIResourceList, error) {
	version := func(gv string) metav1.GroupVersionForDiscovery {
		parsed, _ := schema.ParseGroupVersion(gv)
		return metav1.GroupVersionForDiscovery{GroupVersion: gv, Version: parsed.Version}
	}
	group := func(name string, versions ...string) *metav1.APIGroup {
		g := &metav1.APIGroup{Name: name}
		for _, v := range versions {
			g.Versions = append(g.Versions, version(name+"/"+v))
		}
		g.PreferredVersion = g.Versions[0]
		return g
	}
	list := func(gv string, names ...string) *metav1.APIResourceList {
		l := &metav1.APIResourceList{GroupVersion: gv}
		for _, name := range names {
			l.APIResources = append(l.APIResources, metav1.APIResource{Name: name, Kind: strings.ToUpper(name), Verbs: []string{"list"}})
		}
		return l
	}
	return []*metav1.APIGroup{group("a", "v2", "v1"), group("b", "v2", "v1")},
		[]*metav1.APIResourceList{list("a/v1", "x", "x/status", "y"), list("a/v2", "x"), list("b/v1", "z")},
		&discovery.ErrGroupDiscoveryFailed{Groups: map[schema.GroupVersion]error{{Group: "b", Version: "v2"}: fmt.Errorf("down")}}
}

// TestDiscovery checks that every kind is used in one version, and that a group of
// which a version failed is left out.
func TestDiscovery(t *testing.T) {
	found, err := Discover(fakeDiscovery{})
	if err != nil {
		t.Fatal(err)
	}
	want := []Kind{
		{GVK: schema.GroupVersionKind{Group: "a", Version: "v2", Kind: "X"}, Resource: schema.GroupResource{Group: "a", Resource: "x"}},
		{GVK: schema.GroupVersionKind{Group: "a", Version: "v1", Kind: "Y"}, Resource: schema.GroupResource{Group: "a", Resource: "y"}},
	}
	if !reflect.DeepEqual(found.Kinds, want) || found.Failed["b"] == nil || len(found.Failed) != 1 {
		t.Errorf("found = %+v", found)
	}
	x := schema.GroupResource{Group: "a", Resource: "x"}
	if !found.HasStatus(x.WithVersion("v1")) || found.HasStatus(x.WithVersion("v2")) {
		t.Error("the versions have each other's status subresource")
	}
}
