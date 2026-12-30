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
	"time"

	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
)

// These permissions are all that audit has. The built-in kinds are listed one by one,
// because "*" in the core group would include Secrets, and RBAC can't exclude them.
// TestRoleCoversBuiltInKinds compares them with what Kubernetes serves. Users give
// access to custom resources with the aggregated role in config/rbac.
//
// +kubebuilder:rbac:groups=policy.devopstoolkit.ai,resources=rules;exemptions,verbs=get;list;watch
// +kubebuilder:rbac:groups=policy.devopstoolkit.ai,resources=rules/status,verbs=patch
// +kubebuilder:rbac:groups=wgpolicyk8s.io,resources=policyreports;clusterpolicyreports,verbs=get;list;create;update;delete
// +kubebuilder:rbac:groups="",resources=configmaps;limitranges;namespaces;nodes;persistentvolumeclaims;persistentvolumes;pods;podtemplates;replicationcontrollers;resourcequotas;serviceaccounts;services,verbs=list
// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=mutatingadmissionpolicies;mutatingadmissionpolicybindings;mutatingwebhookconfigurations;validatingadmissionpolicies;validatingadmissionpolicybindings;validatingwebhookconfigurations,verbs=list
// +kubebuilder:rbac:groups=apiextensions.k8s.io,resources=customresourcedefinitions,verbs=get;list
// +kubebuilder:rbac:groups=apiregistration.k8s.io,resources=apiservices,verbs=list
// +kubebuilder:rbac:groups=apps,resources=controllerrevisions;daemonsets;deployments;replicasets;statefulsets,verbs=list
// +kubebuilder:rbac:groups=autoscaling,resources=horizontalpodautoscalers,verbs=list
// +kubebuilder:rbac:groups=batch,resources=cronjobs;jobs,verbs=list
// +kubebuilder:rbac:groups=certificates.k8s.io,resources=certificatesigningrequests;clustertrustbundles,verbs=list
// +kubebuilder:rbac:groups=flowcontrol.apiserver.k8s.io,resources=flowschemas;prioritylevelconfigurations,verbs=list
// +kubebuilder:rbac:groups=networking.k8s.io,resources=ingressclasses;ingresses;networkpolicies;servicecidrs,verbs=list
// +kubebuilder:rbac:groups=node.k8s.io,resources=runtimeclasses,verbs=list
// +kubebuilder:rbac:groups=policy,resources=poddisruptionbudgets,verbs=list
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=clusterrolebindings;clusterroles;rolebindings;roles,verbs=list
// +kubebuilder:rbac:groups=resource.k8s.io,resources=deviceclasses;devicetaintrules;resourceclaims;resourceclaimtemplates;resourcepoolstatusrequests,verbs=list
// +kubebuilder:rbac:groups=scheduling.k8s.io,resources=priorityclasses,verbs=list
// +kubebuilder:rbac:groups=storage.k8s.io,resources=csidrivers;csinodes;storageclasses;volumeattachments;volumeattributesclasses,verbs=list
// +kubebuilder:rbac:groups=storagemigration.k8s.io,resources=storageversionmigrations,verbs=list

const (
	// settleTime lets several changes of rules cause one audit.
	settleTime = 5 * time.Second
	// followUpTime is when an audit follows after something was admitted without being
	// judged, or after an exemption changed. Many of those cause one audit, and whoever may
	// write exemptions can't cause more than one a minute.
	followUpTime = time.Minute
	// followUpPause is the time between audits because of what was admitted without being
	// judged, which everybody can cause.
	followUpPause = 5 * time.Minute
	// The pause after an audit that failed as a whole.
	minRetry = 10 * time.Second
	maxRetry = 15 * time.Minute
)

// everythingRequest is the only request there is: an audit covers all rules, because
// they are judged together.
var everythingRequest = reconcile.Request{Name: "audit"}

// followUp returns the time until the next audit after an exemption changed. While the
// judges keep failing, there is no point in asking them again before the pause ends.
func (a *Auditor) followUp() time.Duration {
	return max(followUpTime, a.breaker.remaining(a.now())+time.Second)
}

// followUpUnjudged is followUp for something that was admitted without being judged.
func (a *Auditor) followUpUnjudged() time.Duration {
	now := a.now()
	return a.followUps.ask(now, now.Add(a.followUp()))
}

func admittedUnjudged(before, after client.Object) bool {
	x, ok := before.(*policyv1alpha1.Rule)
	y, same := after.(*policyv1alpha1.Rule)
	return ok && same && !y.Status.LastAdmittedUnjudged.Equal(x.Status.LastAdmittedUnjudged)
}

// SetupWithManager audits when the manager starts, when rules or exemptions change,
// after something was admitted unjudged, and at every interval. Only the leader does
// it.
func (a *Auditor) SetupWithManager(mgr ctrl.Manager) error {
	type queue = workqueue.TypedRateLimitingInterface[reconcile.Request]
	soon := func(q queue) { q.AddAfter(everythingRequest, settleTime) }
	later := func(q queue) { q.AddAfter(everythingRequest, a.followUp()) }
	return ctrl.NewControllerManagedBy(mgr).
		Named("audit").
		Watches(&policyv1alpha1.Rule{}, handler.Funcs{
			CreateFunc: func(_ context.Context, _ event.CreateEvent, q queue) { soon(q) },
			UpdateFunc: func(_ context.Context, e event.UpdateEvent, q queue) {
				if e.ObjectOld.GetGeneration() != e.ObjectNew.GetGeneration() {
					soon(q)
				} else if admittedUnjudged(e.ObjectOld, e.ObjectNew) {
					q.AddAfter(everythingRequest, a.followUpUnjudged())
				}
			},
			DeleteFunc: func(_ context.Context, _ event.DeleteEvent, q queue) { soon(q) },
		}).
		Watches(&policyv1alpha1.Exemption{}, handler.Funcs{
			CreateFunc: func(_ context.Context, e event.CreateEvent, q queue) {
				if !e.IsInInitialList { // the first audit sees those
					later(q)
				}
			},
			UpdateFunc: func(_ context.Context, _ event.UpdateEvent, q queue) { later(q) },
			DeleteFunc: func(_ context.Context, _ event.DeleteEvent, q queue) { later(q) },
		}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		// Without any rule there is no event, but there may be reports to delete.
		WatchesRawSource(source.Func(func(_ context.Context, q queue) error {
			soon(q)
			return nil
		})).
		WithOptions(controller.Options{
			MaxConcurrentReconciles: 1,
			RateLimiter:             workqueue.NewTypedItemExponentialFailureRateLimiter[reconcile.Request](minRetry, maxRetry),
		}).
		Complete(reconcile.Func(func(ctx context.Context, _ reconcile.Request) (reconcile.Result, error) {
			next, err := a.Run(ctx)
			return reconcile.Result{RequeueAfter: a.followUps.limit(next, a.now())}, err
		}))
}
