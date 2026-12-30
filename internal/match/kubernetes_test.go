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

package match

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
)

const deployments = "deployments"

func find(x Exemptions, rule string, r Resource, name string, now time.Time) *policyv1alpha1.Exemption {
	return x.Find([]*policyv1alpha1.Rule{{Name: "another"}, {Name: rule}}, r, name, now)[rule]
}

func TestExemption(t *testing.T) {
	now := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	at := func(offset time.Duration) *metav1.Time { return new(metav1.NewTime(now.Add(offset))) }
	exemption := func(name string, expires *metav1.Time) policyv1alpha1.Exemption {
		return policyv1alpha1.Exemption{Name: name, Namespace: prodNS, Spec: policyv1alpha1.ExemptionSpec{
			Rules: []string{"r"}, ExpiresAt: expires,
			Resources: []policyv1alpha1.ExemptedResource{{APIGroup: appsGroup, Resource: deployments, Name: "x"}},
		}}
	}
	deleted := exemption("deleted", nil)
	deleted.DeletionTimestamp = at(0)
	deployment := Resource{Group: appsGroup, Resource: deployments, Namespaced: true, Namespace: prodNS}
	with := func(change func(*Resource)) Resource {
		r := deployment
		change(&r)
		return r
	}
	tests := map[string]struct {
		exemptions []policyv1alpha1.Exemption
		rule, name string
		resource   Resource
		want       string
	}{
		"valid":             {[]policyv1alpha1.Exemption{exemption("e", nil)}, "r", "x", deployment, "e"},
		"another rule":      {[]policyv1alpha1.Exemption{exemption("e", nil)}, "s", "x", deployment, ""},
		"another name":      {[]policyv1alpha1.Exemption{exemption("e", nil)}, "r", "y", deployment, ""},
		"no name":           {[]policyv1alpha1.Exemption{exemption("e", nil)}, "r", "", deployment, ""},
		"another namespace": {[]policyv1alpha1.Exemption{exemption("e", nil)}, "r", "x", with(func(r *Resource) { r.Namespace = "other" }), ""},
		"another group":     {[]policyv1alpha1.Exemption{exemption("e", nil)}, "r", "x", with(func(r *Resource) { r.Group = "" }), ""},
		"cluster-scoped":    {[]policyv1alpha1.Exemption{exemption("e", nil)}, "r", "x", with(func(r *Resource) { r.Namespaced = false }), ""},
		"not expired":       {[]policyv1alpha1.Exemption{exemption("e", at(1))}, "r", "x", deployment, "e"},
		"expires now":       {[]policyv1alpha1.Exemption{exemption("e", at(0))}, "r", "x", deployment, ""},
		"being deleted":     {[]policyv1alpha1.Exemption{deleted}, "r", "x", deployment, ""},
		"the last one ends": {[]policyv1alpha1.Exemption{exemption("a", at(1)), exemption("b", at(3)), exemption("c", at(2))}, "r", "x", deployment, "b"},
		"one has no end":    {[]policyv1alpha1.Exemption{exemption("a", at(1)), exemption("b", nil), exemption("c", at(2))}, "r", "x", deployment, "b"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got := ""
			if e := find(NewExemptions(tt.exemptions), tt.rule, tt.resource, tt.name, now); e != nil {
				got = e.Name
			}
			if got != tt.want {
				t.Errorf("Find = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestExemptionOfAnotherNamespace: the ID of a resource is a hash, which somebody could try to
// hit with an exemption in another namespace.
func TestExemptionOfAnotherNamespace(t *testing.T) {
	e := &policyv1alpha1.Exemption{Name: "e", Namespace: "other", Spec: policyv1alpha1.ExemptionSpec{Rules: []string{"r"}}}
	index := Exemptions{newExemptedID(prodNS, appsGroup, deployments, "x"): {e}}
	if e := find(index, "r", Resource{Group: appsGroup, Resource: deployments, Namespaced: true, Namespace: prodNS}, "x", time.Now()); e != nil {
		t.Errorf("exempted by one in the namespace %s", e.Namespace)
	}
}

// TestManyExemptionsForOne: exemptions that name the same resource are read once, not once for
// each rule. Requests for it would otherwise take the CPU from others.
func TestManyExemptionsForOne(t *testing.T) {
	const covering, exemptions = 20, 1000
	name := func(i int) string { return fmt.Sprintf("%s-%03d", strings.Repeat("x", 240), i) }
	rules := make([]*policyv1alpha1.Rule, covering)
	for i := range rules {
		rules[i] = &policyv1alpha1.Rule{Name: name(i)}
	}
	list := make([]policyv1alpha1.Exemption, exemptions)
	for i := range list {
		list[i].Namespace = prodNS
		list[i].Spec.Resources = []policyv1alpha1.ExemptedResource{{APIGroup: appsGroup, Resource: deployments, Name: "x"}}
		for j := range 50 {
			list[i].Spec.Rules = append(list[i].Spec.Rules, name(100+j))
		}
	}
	list[exemptions-1].Spec.Rules[49] = name(0)
	index := NewExemptions(list)
	took := func(rules []*policyv1alpha1.Rule) time.Duration {
		best := time.Hour // other processes only make it slower
		for range 10 {
			started := time.Now()
			found := index.Find(rules, Resource{Group: appsGroup, Resource: deployments, Namespaced: true, Namespace: prodNS}, "x", started)
			best = min(best, time.Since(started))
			if len(found) != 1 || found[name(0)] != &list[exemptions-1] {
				t.Fatalf("%d are exempted", len(found))
			}
		}
		return best
	}
	one, all := took(rules[:1]), took(rules)
	t.Logf("%s for one rule, %s for %d", one, all, covering)
	if all > covering/2*one {
		t.Errorf("%s for one rule, %s for %d", one, all, covering)
	}
}

// TestExemptionsChange checks that nothing is left of an exemption that was removed, and
// that others for the same resource stay.
func TestExemptionsChange(t *testing.T) {
	deployment := Resource{Group: appsGroup, Resource: deployments, Namespaced: true, Namespace: prodNS}
	exemption := func(name string, resources ...string) *policyv1alpha1.Exemption {
		e := &policyv1alpha1.Exemption{Name: name, Namespace: prodNS, Spec: policyv1alpha1.ExemptionSpec{Rules: []string{"r"}}}
		for _, resource := range resources {
			e.Spec.Resources = append(e.Spec.Resources, policyv1alpha1.ExemptedResource{APIGroup: appsGroup, Resource: deployments, Name: resource})
		}
		return e
	}
	a, b := exemption("a", "x", "y"), exemption("b", "x")
	index := Exemptions{}
	index.Add(a)
	index.Add(b)
	index.Remove(a)
	if e := find(index, "r", deployment, "x", time.Now()); e != b {
		t.Errorf("x is exempted by %v", e)
	}
	if e := find(index, "r", deployment, "y", time.Now()); e != nil {
		t.Errorf("y is exempted by %v", e)
	}
	if index.Remove(b); len(index) != 0 {
		t.Errorf("%d resources are left", len(index))
	}
}

func TestNeededToRecover(t *testing.T) {
	for name, tt := range map[string]struct {
		resource Resource
		want     bool
	}{
		"nodes":            {Resource{Resource: "nodes"}, true},
		"RBAC":             {Resource{Group: "rbac.authorization.k8s.io", Resource: "clusterroles"}, true},
		"Karpenter":        {Resource{Group: "x.karpenter.sh", Resource: "y"}, true},
		"Cluster API":      {Resource{Group: "infrastructure.cluster.x-k8s.io", Resource: "y", Namespaced: true, Namespace: prodNS}, true},
		"own namespace":    {Resource{Group: appsGroup, Resource: deployments, Namespaced: true, Namespace: ownNS}, true},
		"system namespace": {Resource{Group: appsGroup, Resource: deployments, Namespaced: true, Namespace: systemNamespace}, true},
		"Deployment":       {Resource{Group: appsGroup, Resource: deployments, Namespaced: true, Namespace: prodNS}, false},
		"Namespace object": {Resource{Resource: namespaces, Namespace: prodNS}, false},
	} {
		if got := NeededToRecover(tt.resource, ownNS); got != tt.want {
			t.Errorf("%s: %v, want %v", name, got, tt.want)
		}
	}
}

func TestExpandGroups(t *testing.T) {
	const otherGroup = "x.devopstoolkit.ai"
	groups := []string{"", appsGroup, "authentication.k8s.io", "policy.devopstoolkit.ai", "s3.aws.m.upbound.io", otherGroup, appsGroup}
	for name, tt := range map[string]struct{ patterns, want []string }{
		"all":        {[]string{"*"}, []string{"", appsGroup, "s3.aws.m.upbound.io", otherGroup}},
		"suffix":     {[]string{"*.devopstoolkit.ai"}, []string{otherGroup}},
		"not served": {[]string{"example.com"}, nil},
		"exact":      {[]string{appsGroup, ""}, []string{"", appsGroup}},
	} {
		got := ExpandGroups(tt.patterns, groups)
		if len(got) != len(tt.want) {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
			continue
		}
		for i := range got {
			if got[i] != tt.want[i] {
				t.Errorf("%s: %q, want %q", name, got, tt.want)
			}
		}
	}
}

func TestIsKubernetes(t *testing.T) {
	for username, want := range map[string]bool{
		controllerManager: true,
		"system:serviceaccount:kube-system:replicaset-controller":   true,
		"system:serviceaccount:default:replicaset-controller":       false,
		"system:serviceaccount:kube-system:some-operator":           false,
		"system:serviceaccount:kube-system:replicaset-controller:x": false,
		"replicaset-controller":                                     false,
		"":                                                          false,
	} {
		if got := IsKubernetes(username); got != want {
			t.Errorf("IsKubernetes(%q) = %v", username, got)
		}
	}
	if !IsCreatedWithoutOwner(schema.GroupResource{Resource: "serviceaccounts"}, "default") ||
		IsCreatedWithoutOwner(schema.GroupResource{Resource: "serviceaccounts"}, "other") {
		t.Error("wrong ServiceAccounts")
	}
}

func TestCreatedFor(t *testing.T) {
	const controllers, apps, replicaSet, podKind = "system:serviceaccount:kube-system:", "apps/v1", "ReplicaSet", "Pod"
	claims := schema.GroupResource{Resource: "persistentvolumeclaims"}
	pod := schema.GroupResource{Resource: pods}
	statefulSets, replicaSets := schema.GroupResource{Group: appsGroup, Resource: "statefulsets"}, schema.GroupResource{Group: appsGroup, Resource: "replicasets"}
	for name, tt := range map[string]struct {
		username         string
		created          schema.GroupResource
		apiVersion, kind string
		want             []schema.GroupResource
	}{
		"Pod of a ReplicaSet":              {controllers + "replicaset-controller", pod, apps, replicaSet, []schema.GroupResource{replicaSets}},
		"claim of a StatefulSet":           {controllers + "statefulset-controller", claims, apps, "StatefulSet", []schema.GroupResource{statefulSets}},
		"claim of a Pod":                   {controllers + "ephemeral-volume-controller", claims, "v1", podKind, []schema.GroupResource{pod}},
		"crafted claim template":           {controllers + "statefulset-controller", claims, "v1", podKind, nil},
		"another controller":               {controllers + "job-controller", pod, apps, replicaSet, nil},
		"a controller that creates none":   {controllers + "node-controller", pod, apps, replicaSet, nil},
		"one name for all, claim":          {controllerManager, claims, "v1", podKind, []schema.GroupResource{statefulSets, pod}},
		"one name for all, Pod":            {controllerManager, pod, apps, replicaSet, []schema.GroupResource{replicaSets}},
		"a kind that is never an owner":    {controllers + "replicaset-controller", pod, "example.com/v1", replicaSet, nil},
		"ResourceClaim":                    {controllers + "resource-claim-controller", resourceClaims, "v1", podKind, []schema.GroupResource{resourceClaimTemplates}},
		"one name for all, ResourceClaim":  {controllerManager, resourceClaims, "v1", podKind, []schema.GroupResource{resourceClaimTemplates}},
		"ResourceClaim of the scheduler":   {"system:kube-scheduler", resourceClaims, "v1", podKind, nil},
		"a user":                           {"jane", pod, apps, replicaSet, nil},
		"the same name in other namespace": {"system:serviceaccount:default:replicaset-controller", pod, apps, replicaSet, nil},
	} {
		object := &metav1.ObjectMeta{OwnerReferences: []metav1.OwnerReference{{APIVersion: tt.apiVersion, Kind: tt.kind, Name: "x", Controller: new(true)}}}
		if got := CreatedFor(tt.username, tt.created, object); !slices.Equal(got, tt.want) {
			t.Errorf("%s: %v, want %v", name, got, tt.want)
		}
	}
	for controller := range createdBy {
		if !IsKubernetes(controllers + controller) {
			t.Errorf("%s isn't a controller of Kubernetes", controller)
		}
	}
}
