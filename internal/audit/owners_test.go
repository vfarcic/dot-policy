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
	workload("apps", "ReplicaSet"), workload("apps", "StatefulSet"),
	workload("batch", "CronJob"), workload("batch", "Job"), workload("resource.k8s.io", "ResourceClaim"),
}

func workload(group, kind string) served.Kind {
	return served.Kind{
		GVK:      schema.GroupVersionKind{Group: group, Version: "v1", Kind: kind},
		Resource: schema.GroupResource{Group: group, Resource: strings.ToLower(kind) + "s"}, Namespaced: true,
	}
}

// link is an object in a chain in which each one says that the next one owns it.
type link struct {
	kind   served.Kind
	image  string // what the object is about; the name of a class for claims
	idle   bool   // a ReplicaSet without replicas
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
		for _, chain := range ownerChains(owner) {
			chains = append(chains, append([]served.Kind{k}, chain...))
		}
	}
	return chains
}

// build makes the object of a link. Every other object has the finalizer and the time of
// one that is being deleted.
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
	case "ReplicaSet":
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

// TestSomebodyIsJudged tries every chain of owners with every combination of contents. An
// object may only be skipped because of an owner that says the same and is judged itself,
// or is skipped because of such an owner.
func TestSomebodyIsJudged(t *testing.T) {
	var links []*link
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var items []any
		for _, l := range links {
			if strings.HasSuffix(r.URL.Path, "/"+l.kind.Resource.Resource) {
				items = append(items, l.object.Object)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{"items": items}); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	l, err := newLister(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	r := newRun(&policyv1alpha1.Rule{Name: "r", Spec: policyv1alpha1.RuleSpec{Match: policyv1alpha1.RuleMatch{APIGroups: []string{"*"}, Resources: []string{"*"}}}})

	check := func(chain []served.Kind, variant int, deleted bool) {
		links = nil
		same := true
		for i, k := range chain {
			l := &link{kind: k, image: "good", idle: k.GVK.Kind == "ReplicaSet" && variant>>(len(chain)+i)&1 == 1}
			if variant>>i&1 == 1 {
				l.image = bad
			}
			links = append(links, l)
			same = same && l.image == links[0].image && !l.idle
		}
		for i := len(links) - 1; i >= 0; i-- {
			var owner *link
			if i+1 < len(links) {
				owner = links[i+1]
			}
			links[i].build(t, fmt.Sprint("object-", i), owner, deleted)
		}
		r.owners = &owners{lister: l, kinds: served.Kinds{Kinds: workloads}, known: map[schema.GroupResource]map[ownerID]description{}, claims: map[claimID]bool{}}
		judged := make([]bool, len(links))
		for i, l := range links {
			rules, _ := r.covering(t.Context(), l.kind, l.object)
			judged[i] = len(rules) > 0
		}
		describe := func() string {
			var text []string
			for i, l := range links {
				text = append(text, fmt.Sprintf("%s(%s, idle: %v, judged: %v)", l.kind.GVK.Kind, l.image, l.idle, judged[i]))
			}
			return strings.Join(text, " <- ")
		}
		for i, l := range links {
			if l.idle || l.kind.GVK.Kind == "ControllerRevision" {
				continue // nothing runs from it
			}
			// Up to the owner that is judged, all have to say the same.
			j := i
			for !judged[j] && !links[j].idle && j+1 < len(links) &&
				(links[j+1].image == l.image || links[j].kind.GVK.Kind == "ResourceClaim") { // its Pod only names it
				j++
				if links[j-1].kind.GVK.Kind == "ResourceClaim" {
					l = links[j]
				}
			}
			if !judged[j] {
				t.Errorf("nobody judges %s, deleted: %v: %s", links[i].kind.GVK.Kind, deleted, describe())
			}
		}
		// And nothing is judged twice without a reason.
		if same && slices.Contains(judged[:len(judged)-1], true) {
			t.Errorf("too much is judged: %s", describe())
		}
	}
	pairs := map[string]bool{}
	for _, k := range workloads {
		for _, chain := range ownerChains(k) {
			if len(chain) == 1 {
				continue
			}
			pairs[chain[0].GVK.Kind+" "+chain[1].GVK.Kind] = true
			for variant := range 1 << (2 * len(chain)) {
				if hasIdle := variant >> len(chain); !canBeIdle(chain, hasIdle) {
					continue
				}
				check(chain, variant, false)
				check(chain, variant, true)
			}
		}
	}
	if len(pairs) != 12 {
		t.Errorf("%d pairs of kinds were tried: %v", len(pairs), pairs)
	}
}

// canBeIdle reports whether only ReplicaSets are chosen, by bit.
func canBeIdle(chain []served.Kind, chosen int) bool {
	for i, k := range chain {
		if chosen>>i&1 == 1 && k.GVK.Kind != "ReplicaSet" {
			return false
		}
	}
	return true
}
