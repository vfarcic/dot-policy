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

package kinds

import (
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

var update = flag.Bool("update", false, "write builtin.txt")

// TestBuiltIn compares the table with the API server envtest runs. It fails when an
// update of Kubernetes changes what is served.
func TestBuiltIn(t *testing.T) {
	env := &envtest.Environment{}
	env.ControlPlane.GetAPIServer().Configure().Set("runtime-config", "api/all=true")
	config, err := env.Start()
	if err != nil {
		t.Fatalf("starting envtest (run through `make test`): %v", err)
	}
	defer func() {
		if err := env.Stop(); err != nil {
			t.Errorf("stopping envtest: %v", err)
		}
	}()
	client, err := discovery.NewDiscoveryClientForConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	_, lists, err := client.ServerGroupsAndResources()
	if err != nil {
		t.Fatal(err)
	}

	var lines []string
	for _, list := range lists {
		names := map[string]bool{}
		for _, resource := range list.APIResources {
			names[resource.Name] = true
		}
		for _, resource := range list.APIResources {
			if strings.Contains(resource.Name, "/") {
				continue
			}
			scope := clusterScope
			if resource.Namespaced {
				scope = namespacedScope
			}
			line := fmt.Sprintf("%s %s %s %s", list.GroupVersion, resource.Kind, resource.Name, scope)
			if names[resource.Name+"/status"] {
				line += " " + statusColumn
			}
			lines = append(lines, line+"\n")
		}
	}
	slices.Sort(lines)
	served := strings.Join(lines, "")
	if *update {
		if err := os.WriteFile("builtin.txt", []byte(served), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if served != table {
		t.Error("builtin.txt differs from what Kubernetes serves: run `make kinds` and check the changes")
	}
}

func TestLookup(t *testing.T) {
	for gvk, want := range map[schema.GroupVersionKind]Kind{
		{Version: "v1", Kind: "Service"}:                             {"services", true, true},
		{Version: "v1", Kind: "ConfigMap"}:                           {"configmaps", true, false},
		{Version: "v1", Kind: "Namespace"}:                           {"namespaces", false, true},
		{Group: "networking.k8s.io", Version: "v1", Kind: "Ingress"}: {"ingresses", true, true},
	} {
		if got, ok := BuiltIn(gvk); !ok || got != want {
			t.Errorf("%s = %+v, %v", gvk, got, ok)
		}
	}
	for _, gvk := range []schema.GroupVersionKind{
		{Version: "v1", Kind: "service"}, {Group: "apps", Version: "v2", Kind: "Deployment"}, {},
	} {
		if got, ok := BuiltIn(gvk); ok {
			t.Errorf("%s = %+v", gvk, got)
		}
	}
	for kind, want := range map[schema.GroupKind]bool{
		{Group: "batch", Kind: "Job"}: true, {Kind: "Pod"}: true, {Kind: "Job"}: false, {Group: "batch"}: false,
	} {
		if IsBuiltIn(kind) != want {
			t.Errorf("IsBuiltIn(%s) = %v", kind, !want)
		}
	}
}
