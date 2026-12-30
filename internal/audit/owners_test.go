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
package audit

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/match"
	"github.com/vfarcic/dot-policy/internal/served"
)

// The kinds that Kubernetes creates objects for, and those that it creates.
var workloads = []served.Kind{
	workload("", "Pod"), workload("", "ReplicationController"), workload("", "PersistentVolumeClaim"),
	workload("apps", "ControllerRevision"), workload("apps", "DaemonSet"), workload("apps", "Deployment"),
	workload("apps", replicaSetKind), workload("apps", "StatefulSet"),
	workload("batch", "CronJob"), workload("batch", "Job"), workload("resource.k8s.io", "ResourceClaim"),
}

func workload(group, kind string) served.Kind {
	return served.Kind{
		GVK:      schema.GroupVersionKind{Group: group, Version: "v1", Kind: kind},
		Resource: schema.GroupResource{Group: group, Resource: strings.ToLower(kind) + "s"}, Namespaced: true,
	}
}

// link is an object in a chain.
type link struct {
	kind   served.Kind
	image  string // what the object is about; the name of a class for claims
	idle   bool   // a ReplicaSet without replicas
	judged bool
	object *unstructured.Unstructured
}

// ownerChains returns every chain of kinds that starts with the kind.
func ownerChains(k served.Kind) [][]served.Kind {
	chains := [][]served.Kind{{k}}
	for _, owner := range workloads {
		object := &unstructured.Unstructured{Object: map[string]any{}}
		object.SetOwnerReferences([]metav1.OwnerReference{{
			APIVersion: owner.GVK.GroupVersion().String(), Kind: owner.GVK.Kind, Controller: new(true),
		}})
		if _, _, ok := match.OwnerOf(k.Resource, object); !ok {
			continue
		}
		for _, others := range ownerChains(owner) {
			chains = append(chains, append([]served.Kind{k}, others...))
		}
	}
	return chains
}

// build makes the object of a link. If it is deleted, a finalizer keeps it.
func (l *link) build(t *testing.T, name string, owner *link, deleted bool) {
	t.Helper()
	claim := fmt.Sprintf(`{"spec": {"storageClassName": %q}}`, l.image)
	pod := fmt.Sprintf(`{"containers": [{"name": "c", "image": %q}], "volumes": [{"name": "data", "ephemeral": {"volumeClaimTemplate": %s}}]}`, l.image, claim)
	content := fmt.Sprintf(`{"spec": {"replicas": 1, "template": {"spec": %s}, "volumeClaimTemplates": [{"metadata": {"name": "disk"}, %s]}}`, pod, claim[1:])
	switch l.kind.GVK.Kind {
	case "Pod":
		content = fmt.Sprintf(`{"spec": %s, "status": {"resourceClaimStatuses": [{"name": "c", "resourceClaimName": "object-0"}]}}`, pod)
	case "PersistentVolumeClaim":
		content = claim
		name = owner.object.GetName() + "-data"
		if owner.kind.GVK.Kind == "StatefulSet" {
			name = "disk-" + owner.object.GetName() + "-0"
		}
	case "CronJob":
		content = fmt.Sprintf(`{"spec": {"jobTemplate": {"spec": {"template": {"spec": %s}}}}}`, pod)
	case "Job":
		content = fmt.Sprintf(`{"spec": {"template": {"spec": %s}}}`, pod)
	case replicaSetKind:
		if l.idle {
			content = strings.Replace(content, `"replicas": 1`, `"replicas": 0`, 1)
		}
	}
	object, err := decode(l.kind, []byte(content))
	if err != nil {
		t.Fatal(err, content)
	}
	object.SetNamespace("ns")
	object.SetName(name)
	object.SetUID(types.UID("uid-of-" + name))
	if owner != nil {
		object.SetOwnerReferences([]metav1.OwnerReference{{
			APIVersion: owner.object.GetAPIVersion(), Kind: owner.object.GetKind(), Name: owner.object.GetName(), UID: owner.object.GetUID(),
			Controller: new(true),
		}})
	}
	if deleted {
		object.SetFinalizers([]string{"example.com/keep"})
		object.SetDeletionTimestamp(new(metav1.Now()))
	}
	l.object = object
}

// chain has objects of which each one says that the next one owns it.
type chain []*link

// newChain returns a chain of the kinds. The first bits of variant say which objects
// violate the rule, and the next ones which of them are idle.
func newChain(t *testing.T, kinds []served.Kind, variant int, deleted bool) chain {
	t.Helper()
	links := make(chain, len(kinds))
	var owner *link
	for i, k := range slices.Backward(kinds) {
		links[i] = &link{kind: k, image: harmless, idle: variant>>(len(kinds)+i)&1 == 1}
		if variant>>i&1 == 1 {
			links[i].image = bad
		}
		links[i].build(t, fmt.Sprint("object-", i), owner, deleted)
		owner = links[i]
	}
	return links
}

func (c chain) String() string {
	text := make([]string, 0, len(c))
	for _, l := range c {
		text = append(text, fmt.Sprintf("%s(%s, idle: %v, judged: %v)", l.kind.GVK.Kind, l.image, l.idle, l.judged))
	}
	return strings.Join(text, " <- ")
}

// isJudged reports whether the first object is judged, or an owner that says the same
// about it. Whatever is skipped although it is idle says nothing.
func (c chain) isJudged() bool {
	first := c[0]
	if first.judged || first.idle || len(c) == 1 {
		return first.judged
	}
	return c[1].image == first.image && c[1:].isJudged()
}

// same reports whether judging the last object is enough.
func (c chain) same() bool {
	return !slices.ContainsFunc(c, func(l *link) bool { return l.idle || l.image != c[0].image })
}

func (c chain) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	items := []any{}
	for _, l := range c {
		if strings.HasSuffix(r.URL.Path, "/"+l.kind.Resource.Resource) {
			items = append(items, l.object.Object)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
}

// TestSomebodyIsJudged tries every chain of owners with every combination of contents. An
// object may only be skipped because of an owner that says the same and is judged itself,
// or is skipped because of such an owner.
func TestSomebodyIsJudged(t *testing.T) {
	var links chain
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { links.ServeHTTP(w, r) }))
	defer server.Close()
	l, err := newLister(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	r := newRun(&policyv1alpha1.Rule{Name: "r", Spec: policyv1alpha1.RuleSpec{Match: policyv1alpha1.RuleMatch{APIGroups: []string{"*"}, Resources: []string{"*"}}}})
	check := func(t *testing.T) {
		t.Helper()
		r.owners = newOwners(l, served.Kinds{Kinds: workloads})
		for _, l := range links {
			rules, _ := r.covering(t.Context(), l.kind, l.object)
			l.judged = len(rules) > 0
		}
		for i, l := range links {
			// Nothing runs from the others.
			if !l.idle && l.kind.GVK.Kind != "ControllerRevision" && !links[i:].isJudged() {
				t.Errorf("nobody judges %s: %s", l.kind.GVK.Kind, links)
			}
		}
		if links.same() && slices.ContainsFunc(links[:len(links)-1], func(l *link) bool { return l.judged }) {
			t.Errorf("too much is judged: %s", links)
		}
	}
	pairs := map[string]bool{}
	for _, k := range workloads {
		for _, kinds := range ownerChains(k) {
			if len(kinds) == 1 {
				continue
			}
			pairs[kinds[0].GVK.Kind+" "+kinds[1].GVK.Kind] = true
			for variant := range 1 << (2 * len(kinds)) {
				if !canBeIdle(kinds, variant>>len(kinds)) {
					continue
				}
				for _, deleted := range []bool{false, true} {
					links = newChain(t, kinds, variant, deleted)
					check(t)
				}
			}
		}
	}
	if len(pairs) != 11 {
		t.Errorf("%d pairs of kinds were tried: %v", len(pairs), pairs)
	}

	// The Pod names its claim, but doesn't say what is in it.
	links = newChain(t, []served.Kind{workload("resource.k8s.io", "ResourceClaim"), workload("", "Pod")}, 1, false)
	if check(t); !links[0].judged {
		t.Errorf("nobody judges the claim: %s", links)
	}
}

// canBeIdle reports whether only ReplicaSets are chosen, by bit.
func canBeIdle(kinds []served.Kind, chosen int) bool {
	for i, k := range kinds {
		if chosen>>i&1 == 1 && k.GVK.Kind != replicaSetKind {
			return false
		}
	}
	return true
}

// TestScaledReplicaSet: a ReplicaSet that is scaled down after the owners were read must not
// be skipped, because its Pods were skipped for it.
func TestScaledReplicaSet(t *testing.T) {
	kinds := []served.Kind{workload("", "Pod"), workload("apps", replicaSetKind), workload("apps", "Deployment")}
	const violating = 0b011 // the Pod and the ReplicaSet, but not the Deployment
	links := newChain(t, kinds, violating, false)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { links.ServeHTTP(w, r) }))
	defer server.Close()
	l, err := newLister(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	r := newRun(&policyv1alpha1.Rule{Name: "r", Spec: policyv1alpha1.RuleSpec{Match: policyv1alpha1.RuleMatch{APIGroups: []string{"*"}, Resources: []string{"*"}}}})
	r.owners = newOwners(l, served.Kinds{Kinds: workloads})
	judged := func(l *link) bool {
		rules, _ := r.covering(t.Context(), l.kind, l.object)
		return len(rules) > 0
	}
	if judged(links[0]) {
		t.Fatal("the Pod is judged, although its ReplicaSet describes it")
	}
	if err := unstructured.SetNestedField(links[1].object.Object, int64(0), "spec", "replicas"); err != nil {
		t.Fatal(err)
	}
	if !judged(links[1]) {
		t.Error("nobody judges the ReplicaSet or its Pod")
	}
	r.owners = newOwners(l, r.owners.kinds) // the next audit
	if !judged(links[0]) || judged(links[1]) {
		t.Error("the next audit doesn't judge the Pod instead of the ReplicaSet")
	}
}

// TestManyOwners: what is remembered about the owners in one namespace has a limit, which
// doesn't affect other namespaces. What is created for the rest is judged itself.
func TestManyOwners(t *testing.T) {
	sets := workload("apps", "StatefulSet")
	links := make(chain, 0, 2)
	for _, namespace := range []string{"many", "few"} {
		l := newChain(t, []served.Kind{sets}, 0, false)[0]
		l.object.SetNamespace(namespace)
		links = append(links, l)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { links.ServeHTTP(w, r) }))
	defer server.Close()
	l, err := newLister(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	o := newOwners(l, served.Kinds{Kinds: workloads})
	o.bytes["many"] = maxOwnerBytes - 1
	known := o.of(t.Context(), sets.Resource)
	if _, ok := known[newOwnerID("few", "object-0", "uid-of-object-0")]; !ok || len(known) != 1 {
		t.Errorf("%d owners are known, among them the one of the other namespace: %v", len(known), ok)
	}
	if len(o.claims) != 1 || o.bytes["many"] != maxOwnerBytes-1 {
		t.Errorf("%d claims, %d bytes", len(o.claims), o.bytes["many"])
	}
}
