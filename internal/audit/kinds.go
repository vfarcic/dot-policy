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
	"context"
	"slices"
	"sync"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/match"
	"github.com/vfarcic/dot-policy/internal/served"
)

// coversKind reports whether the rule can cover objects of the kind.
func (a *Auditor) coversKind(rule *policyv1alpha1.Rule, k served.Kind) bool {
	return !match.IsMaintainedKind(k.Resource) && match.Covers(rule.Spec.Match, k.In(""), a.config.ExcludedNamespaces)
}

// coversGroup is coversKind for a group whose kinds are unknown.
func (a *Auditor) coversGroup(rule *policyv1alpha1.Rule, group string) bool {
	return slices.ContainsFunc(append([]string{"unknown"}, rule.Spec.Match.Resources...), func(resource string) bool {
		r := schema.GroupResource{Group: group, Resource: resource}
		return a.coversKind(rule, served.Kind{Resource: r}) || a.coversKind(rule, served.Kind{Resource: r, Namespaced: true})
	})
}

// owners knows which objects exist that Kubernetes creates others for. Owner
// references can be written by users, so one that names no existing object counts
// for nothing.
type owners struct {
	client client.Reader
	kinds  served.Kinds

	mu    sync.Mutex
	known map[schema.GroupResource]func() map[string]struct{}
}

// exists reports whether the owner exists. It reads the metadata of all owners of
// that kind once.
func (o *owners) exists(ctx context.Context, r schema.GroupResource, namespace string, reference metav1.OwnerReference) bool {
	o.mu.Lock()
	list, ok := o.known[r]
	if !ok {
		list = sync.OnceValue(func() map[string]struct{} { return o.list(ctx, r) })
		o.known[r] = list
	}
	o.mu.Unlock()
	_, ok = list()[ownerKey(namespace, reference.Name, string(reference.UID))]
	return ok
}

func ownerKey(namespace, name, uid string) string { return namespace + "/" + name + "/" + uid }

func (o *owners) list(ctx context.Context, r schema.GroupResource) map[string]struct{} {
	k, ok := o.kinds.Find(r)
	if !ok {
		return nil
	}
	keys := map[string]struct{}{}
	list := &metav1.PartialObjectMetadataList{}
	list.SetGroupVersionKind(k.GVK.GroupVersion().WithKind(k.GVK.Kind + "List"))
	if err := eachPage(ctx, o.client, list, ownerPageSize, func() error {
		for _, item := range list.Items {
			keys[ownerKey(item.Namespace, item.Name, string(item.UID))] = struct{}{}
		}
		return nil
	}); err != nil {
		log.FromContext(ctx).Error(err, "Could not list owners, judging what was created for them", "resource", r.String())
		return nil
	}
	return keys
}
