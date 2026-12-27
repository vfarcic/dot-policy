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
	"errors"
	"slices"
	"strings"
	"sync"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/match"
)

// kind is a kind of resource the cluster serves.
type kind struct {
	gvk        schema.GroupVersionKind
	resource   schema.GroupResource
	namespaced bool
	hasStatus  bool // has the status subresource
}

func (k kind) in(namespace string) match.Resource {
	return match.Resource{
		Group: k.resource.Group, Resource: k.resource.Resource, Namespaced: k.namespaced, Namespace: namespace,
	}
}

// neverAudited are kinds that Kubernetes writes itself and that no person can fix.
// Many of them change all the time, and every change would be a paid judgment. The
// webhook still sees the ones that people write.
var neverAudited = []schema.GroupResource{
	{Resource: "endpoints"},
	{Resource: "componentstatuses"},
	{Group: "discovery.k8s.io", Resource: "endpointslices"},
	{Group: "coordination.k8s.io", Resource: "leasecandidates"},
	{Group: "certificates.k8s.io", Resource: "podcertificaterequests"},
	{Group: "networking.k8s.io", Resource: "ipaddresses"},
	{Group: "internal.apiserver.k8s.io", Resource: "storageversions"},
}

func isNeverAudited(r schema.GroupResource) bool {
	// Measurements, which change constantly and can't be written.
	return slices.Contains(neverAudited, r) || r.Group == "metrics.k8s.io" || strings.HasSuffix(r.Group, ".metrics.k8s.io")
}

// clusterKinds is what discovery found.
type clusterKinds struct {
	kinds  []kind // sorted
	failed map[string]error
}

func (c clusterKinds) find(r schema.GroupResource) (kind, bool) {
	i := slices.IndexFunc(c.kinds, func(k kind) bool { return k.resource == r })
	if i < 0 {
		return kind{}, false
	}
	return c.kinds[i], true
}

// discoverKinds lists every kind that can be listed, each in the version its group
// prefers. A group is left out completely if one of its versions failed: another
// version would look like a change of every object.
func discoverKinds(d discovery.DiscoveryInterface) (clusterKinds, error) {
	found := clusterKinds{failed: map[string]error{}}
	groups, lists, err := d.ServerGroupsAndResources()
	if partial, ok := errors.AsType[*discovery.ErrGroupDiscoveryFailed](err); ok {
		for version, err := range partial.Groups {
			found.failed[version.Group] = err
		}
	} else if err != nil {
		return found, err
	}
	byVersion := map[string][]metav1.APIResource{}
	for _, list := range lists {
		byVersion[list.GroupVersion] = append(byVersion[list.GroupVersion], list.APIResources...)
	}
	for _, group := range groups {
		if found.failed[group.Name] != nil {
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
				if done[r.Name] || strings.Contains(r.Name, "/") || !slices.Contains(r.Verbs, "list") {
					continue
				}
				done[r.Name] = true
				found.kinds = append(found.kinds, kind{
					gvk: gv.WithKind(r.Kind), resource: gv.WithResource(r.Name).GroupResource(), namespaced: r.Namespaced,
					hasStatus: slices.ContainsFunc(resources, func(s metav1.APIResource) bool { return s.Name == r.Name+"/status" }),
				})
			}
		}
	}
	slices.SortFunc(found.kinds, func(a, b kind) int { return strings.Compare(a.resource.String(), b.resource.String()) })
	return found, nil
}

// coversKind reports whether the rule can cover objects of the kind.
func (a *Auditor) coversKind(rule *policyv1alpha1.Rule, k kind) bool {
	return !isNeverAudited(k.resource) && match.Covers(rule.Spec.Match, k.in(""), a.config.ExcludedNamespaces)
}

// coversGroup is coversKind for a group whose kinds are unknown.
func (a *Auditor) coversGroup(rule *policyv1alpha1.Rule, group string) bool {
	return slices.ContainsFunc(append([]string{"unknown"}, rule.Spec.Match.Resources...), func(resource string) bool {
		r := schema.GroupResource{Group: group, Resource: resource}
		return a.coversKind(rule, kind{resource: r}) || a.coversKind(rule, kind{resource: r, namespaced: true})
	})
}

// Groups with controllers of Kubernetes.
const (
	appsGroup  = "apps"
	batchGroup = "batch"
)

var (
	podOwner         = owner{schema.GroupKind{Kind: "Pod"}, "pods"}
	replicationOwner = owner{schema.GroupKind{Kind: "ReplicationController"}, "replicationcontrollers"}
	deploymentOwner  = owner{schema.GroupKind{Group: appsGroup, Kind: "Deployment"}, "deployments"}
	replicaSetOwner  = owner{schema.GroupKind{Group: appsGroup, Kind: "ReplicaSet"}, "replicasets"}
	statefulSetOwner = owner{schema.GroupKind{Group: appsGroup, Kind: "StatefulSet"}, "statefulsets"}
	daemonSetOwner   = owner{schema.GroupKind{Group: appsGroup, Kind: "DaemonSet"}, "daemonsets"}
	jobOwner         = owner{schema.GroupKind{Group: batchGroup, Kind: "Job"}, "jobs"}
	cronJobOwner     = owner{schema.GroupKind{Group: batchGroup, Kind: "CronJob"}, "cronjobs"}

	// controllers lists the owners for which Kubernetes' own controllers create
	// objects.
	controllers = map[schema.GroupResource][]owner{
		podOwner.groupResource():                               {replicaSetOwner, statefulSetOwner, daemonSetOwner, jobOwner, replicationOwner},
		replicaSetOwner.groupResource():                        {deploymentOwner},
		jobOwner.groupResource():                               {cronJobOwner},
		{Group: appsGroup, Resource: "controllerrevisions"}:    {statefulSetOwner, daemonSetOwner},
		{Resource: "persistentvolumeclaims"}:                   {statefulSetOwner, podOwner},
		{Group: "resource.k8s.io", Resource: "resourceclaims"}: {podOwner},
	}
)

type owner struct {
	kind     schema.GroupKind
	resource string
}

func (o owner) groupResource() schema.GroupResource {
	return schema.GroupResource{Group: o.kind.Group, Resource: o.resource}
}

// owners knows which objects exist that Kubernetes creates others for. Owner
// references can be written by users, so one that names no existing object counts
// for nothing.
type owners struct {
	client client.Reader
	kinds  clusterKinds

	mu    sync.Mutex
	known map[schema.GroupResource]func() map[string]struct{}
}

// find returns the resource of the owner that the object was created for by one of
// Kubernetes' own controllers, as far as the object shows it.
func (o *owners) find(k kind, object *unstructured.Unstructured) (schema.GroupResource, metav1.OwnerReference, bool) {
	candidates := controllers[k.resource]
	if len(candidates) == 0 {
		return schema.GroupResource{}, metav1.OwnerReference{}, false
	}
	reference := metav1.GetControllerOf(object)
	if reference == nil {
		return schema.GroupResource{}, metav1.OwnerReference{}, false
	}
	gk := schema.FromAPIVersionAndKind(reference.APIVersion, reference.Kind).GroupKind()
	for _, candidate := range candidates {
		if candidate.kind == gk {
			return candidate.groupResource(), *reference, true
		}
	}
	return schema.GroupResource{}, metav1.OwnerReference{}, false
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
	k, ok := o.kinds.find(r)
	if !ok {
		return nil
	}
	keys := map[string]struct{}{}
	list := &metav1.PartialObjectMetadataList{}
	list.SetGroupVersionKind(k.gvk.GroupVersion().WithKind(k.gvk.Kind + "List"))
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
