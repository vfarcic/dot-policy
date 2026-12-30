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
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// This file lists what Kubernetes does by itself. Webhook and audit share it. When a
// Kubernetes minor adds a controller, TestKubernetesUsernames in internal/webhook
// fails.

const (
	// APIServer is the name under which the API server writes its own objects, such as
	// the default ClusterRoles. Nobody can act through it.
	APIServer = "system:apiserver"
	// controllerManager is the name of all controllers if they don't have service
	// accounts of their own.
	controllerManager = "system:kube-controller-manager"

	// Groups with controllers of Kubernetes.
	appsGroup  = "apps"
	batchGroup = "batch"

	certificatesGroup = "certificates.k8s.io"
	resourceGroup     = "resource.k8s.io"

	pods                   = "pods"
	namespaces             = "namespaces"
	nodes                  = "nodes"
	configMaps             = "configmaps"
	serviceAccounts        = "serviceaccounts"
	persistentVolumeClaims = "persistentvolumeclaims"

	// systemNamespace is where Kubernetes' own components run.
	systemNamespace = "kube-system"
)

// kubernetesControllers are the service accounts of Kubernetes' controllers in
// kube-system. Operators can run in that namespace too, so its group says nothing.
var kubernetesControllers = []string{
	"attachdetach-controller", "certificate-controller", "clusterrole-aggregation-controller", "cronjob-controller",
	"daemon-set-controller", "deployment-controller", "device-taint-eviction-controller", "disruption-controller",
	"endpoint-controller", "endpointslice-controller", "endpointslicemirroring-controller", "ephemeral-volume-controller",
	"expand-controller", "generic-garbage-collector", "horizontal-pod-autoscaler", "job-controller",
	"kube-apiserver-serving-clustertrustbundle-publisher", "legacy-service-account-token-cleaner", "namespace-controller",
	"node-controller", "persistent-volume-binder", "pod-garbage-collector", "podcertificaterequestcleaner",
	"pv-protection-controller", "pvc-protection-controller", "replicaset-controller", "replication-controller",
	"resource-claim-controller", "resourcequota-controller", "root-ca-cert-publisher", "route-controller",
	"selinux-warning-controller", "service-account-controller", "service-cidrs-controller", "service-controller",
	"statefulset-controller", "storage-version-migrator-controller", "ttl-after-finished-controller", "ttl-controller",
	"validatingadmissionpolicy-status-controller", "volumeattributesclass-protection-controller",
}

// KubernetesUsernames returns the exact names under which Kubernetes' own components
// write. Only the username of a request says who made it: everything in the object
// can be written by users.
func KubernetesUsernames() []string {
	names := make([]string, 0, len(kubernetesControllers)+3)
	names = append(names, APIServer, controllerManager, "system:kube-scheduler")
	for _, controller := range kubernetesControllers {
		names = append(names, "system:serviceaccount:"+systemNamespace+":"+controller)
	}
	return names
}

var kubernetesUsernames = KubernetesUsernames()

// IsKubernetes reports whether the user of a request is one of Kubernetes' own
// components.
func IsKubernetes(username string) bool { return slices.Contains(kubernetesUsernames, username) }

// maintained are kinds that Kubernetes or its drivers write and that no person can fix.
var maintained = []schema.GroupResource{
	{Resource: "endpoints"},
	{Resource: "componentstatuses"},
	{Group: "discovery.k8s.io", Resource: "endpointslices"},
	{Group: "coordination.k8s.io", Resource: "leasecandidates"},
	{Group: certificatesGroup, Resource: "podcertificaterequests"},
	{Group: "networking.k8s.io", Resource: "ipaddresses"},
	{Group: "internal.apiserver.k8s.io", Resource: "storageversions"},
	// Drivers write these, whenever capacity or devices change.
	{Group: "storage.k8s.io", Resource: "csistoragecapacities"},
	{Group: resourceGroup, Resource: "resourceslices"},
}

// IsMaintainedKind reports whether Kubernetes writes the objects of a kind. Many of
// them change all the time, and every change would be a paid judgment. What people
// write is judged at admission nevertheless.
func IsMaintainedKind(r schema.GroupResource) bool {
	// Measurements, which change constantly and can't be written.
	return slices.Contains(maintained, r) || r.Group == "metrics.k8s.io" || strings.HasSuffix(r.Group, ".metrics.k8s.io")
}

// IsRestored reports whether Kubernetes undoes every change of the object.
func IsRestored(r schema.GroupResource, name string) bool {
	return r == schema.GroupResource{Resource: configMaps} && name == "kube-root-ca.crt"
}

// IsCreatedWithoutOwner reports whether Kubernetes' controllers create the object
// for no other object, so that no person can fix it. It says nothing about later
// changes, or about who wrote it.
func IsCreatedWithoutOwner(r schema.GroupResource, name string) bool {
	return IsMaintainedKind(r) || IsRestored(r, name) ||
		r == schema.GroupResource{Resource: serviceAccounts} && name == "default"
}

// owner is a kind for which Kubernetes' own controllers create objects.
type owner struct {
	kind     schema.GroupKind
	resource string
}

func (o owner) groupResource() schema.GroupResource {
	return schema.GroupResource{Group: o.kind.Group, Resource: o.resource}
}

var (
	podOwner         = owner{schema.GroupKind{Kind: "Pod"}, pods}
	replicationOwner = owner{schema.GroupKind{Kind: "ReplicationController"}, "replicationcontrollers"}
	deploymentOwner  = owner{schema.GroupKind{Group: appsGroup, Kind: "Deployment"}, "deployments"}
	replicaSetOwner  = owner{schema.GroupKind{Group: appsGroup, Kind: "ReplicaSet"}, "replicasets"}
	statefulSetOwner = owner{schema.GroupKind{Group: appsGroup, Kind: "StatefulSet"}, "statefulsets"}
	daemonSetOwner   = owner{schema.GroupKind{Group: appsGroup, Kind: "DaemonSet"}, "daemonsets"}
	jobOwner         = owner{schema.GroupKind{Group: batchGroup, Kind: "Job"}, "jobs"}
	cronJobOwner     = owner{schema.GroupKind{Group: batchGroup, Kind: "CronJob"}, "cronjobs"}

	owners = map[schema.GroupResource][]owner{
		podOwner.groupResource():                            {replicaSetOwner, statefulSetOwner, daemonSetOwner, jobOwner, replicationOwner},
		replicaSetOwner.groupResource():                     {deploymentOwner},
		jobOwner.groupResource():                            {cronJobOwner},
		{Group: appsGroup, Resource: "controllerrevisions"}: {statefulSetOwner, daemonSetOwner},
		{Resource: persistentVolumeClaims}:                  {statefulSetOwner, podOwner},
		resourceClaims:                                      {podOwner},
	}

	// A Pod only names the template of a ResourceClaim, so judging the Pod says nothing about
	// what is in the claim.
	resourceClaims         = schema.GroupResource{Group: resourceGroup, Resource: "resourceclaims"}
	resourceClaimTemplates = schema.GroupResource{Group: resourceGroup, Resource: "resourceclaimtemplates"}
)

// OwnerOf returns the owner that the object was created for by one of Kubernetes'
// own controllers, as far as the object shows it. Users can write such a reference
// too: only CreatedFor, or a comparison with the owner, says whether it is true.
//
// ResourceClaims have none: their Pod doesn't say what is in them, and nothing in them
// proves that they come from a template.
func OwnerOf(r schema.GroupResource, object metav1.Object) (schema.GroupResource, metav1.OwnerReference, bool) {
	o, reference := ownerOf(r, object)
	if reference == nil || r == resourceClaims {
		return schema.GroupResource{}, metav1.OwnerReference{}, false
	}
	return o.groupResource(), *reference, true
}

func ownerOf(r schema.GroupResource, object metav1.Object) (owner, *metav1.OwnerReference) {
	candidates := owners[r]
	if len(candidates) == 0 {
		return owner{}, nil
	}
	reference := metav1.GetControllerOf(object)
	if reference == nil {
		return owner{}, nil
	}
	gk := schema.FromAPIVersionAndKind(reference.APIVersion, reference.Kind).GroupKind()
	for _, candidate := range candidates {
		if candidate.kind == gk {
			return candidate, reference
		}
	}
	return owner{}, nil
}

// createdBy says for which owners a controller creates objects.
var createdBy = map[string]owner{
	"replicaset-controller":       replicaSetOwner,
	"replication-controller":      replicationOwner,
	"statefulset-controller":      statefulSetOwner,
	"daemon-set-controller":       daemonSetOwner,
	"job-controller":              jobOwner,
	"cronjob-controller":          cronJobOwner,
	"deployment-controller":       deploymentOwner,
	"ephemeral-volume-controller": podOwner,
	"resource-claim-controller":   podOwner,
}

// CreatedFor returns the kinds of owners that a Kubernetes controller, given by its
// username, may have created the object for, or that of the template for a ResourceClaim.
// They are the kinds that say what is in the object. There is more than one if it can't be
// told which one it was. It returns none if the owner isn't known.
//
// The reference alone isn't enough: the StatefulSet controller copies the claim
// templates with everything users wrote there, including owner references.
func CreatedFor(username string, r schema.GroupResource, object metav1.Object) []schema.GroupResource {
	named, reference := ownerOf(r, object)
	if reference == nil {
		return nil
	}
	if controller, ok := strings.CutPrefix(username, "system:serviceaccount:"+systemNamespace+":"); ok {
		if createdBy[controller] != named {
			return nil
		}
		return []schema.GroupResource{contentOf(r, named)}
	}
	if username != controllerManager {
		return nil
	}
	if r != (schema.GroupResource{Resource: persistentVolumeClaims}) {
		return []schema.GroupResource{contentOf(r, named)}
	}
	// All controllers share the name, so a reference in a claim may come from a template.
	var possible []schema.GroupResource
	for _, candidate := range owners[r] {
		possible = append(possible, candidate.groupResource())
	}
	return possible
}

// contentOf returns the kind that says what is in an object that was created for an owner.
func contentOf(r schema.GroupResource, o owner) schema.GroupResource {
	if r == resourceClaims {
		return resourceClaimTemplates
	}
	return o.groupResource()
}

// What a cluster needs to start nodes and to repair dot-policy. A rule with
// onJudgeFailure: Block can reject violations here, but never blocks because they
// couldn't be judged: dot-policy or the network to the judges may depend on the request.
var (
	// RecoveryGroups are whole API groups.
	RecoveryGroups = []string{
		"admissionregistration.k8s.io", "apiextensions.k8s.io", "apiregistration.k8s.io", certificatesGroup,
		"flowcontrol.apiserver.k8s.io", "node.k8s.io", "rbac.authorization.k8s.io", "scheduling.k8s.io", "storage.k8s.io",
		"karpenter.sh", "cluster.x-k8s.io",
	}
	// RecoverySuffixes are the ends of names of API groups.
	RecoverySuffixes = []string{".karpenter.sh", ".cluster.x-k8s.io"}
	// RecoveryResources are resources in the core group.
	RecoveryResources = []string{nodes}
)

// RecoveryNamespaces returns the namespaces in which nothing is blocked because there
// is no answer.
func RecoveryNamespaces(ownNamespace string) []string {
	return DefaultExcludedNamespaces(ownNamespace)
}

// NeededToRecover reports whether blocking the resource because there is no answer
// could keep the cluster or dot-policy from recovering.
func NeededToRecover(r Resource, ownNamespace string) bool {
	if r.Namespaced && slices.Contains(RecoveryNamespaces(ownNamespace), r.Namespace) {
		return true
	}
	return slices.Contains(RecoveryGroups, r.Group) || r.Group == "" && slices.Contains(RecoveryResources, r.Resource) ||
		slices.ContainsFunc(RecoverySuffixes, func(suffix string) bool { return strings.HasSuffix(r.Group, suffix) })
}
