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

package webhook

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/discovery"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/metrics"
	"github.com/vfarcic/dot-policy/internal/rulestatus"
)

// The webhook configuration is updated by name. Listing CRDs is for the groups that
// wildcards stand for. The permission for the Secret is in
// config/rbac/webhook_certificate_role.yaml, because it is limited to one namespace.
//
// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=validatingwebhookconfigurations,resourceNames=dot-policy-webhook,verbs=get;update;watch
// +kubebuilder:rbac:groups=apiextensions.k8s.io,resources=customresourcedefinitions,verbs=get;list;watch

// reconciler keeps the webhook configuration and the certificate up to date, and says in
// the status of the rules whether they are enforced.
type reconciler struct {
	Options
	reader    client.Reader // has a cache
	discovery discovery.DiscoveryInterface
	now       func() time.Time

	// updated is when the configuration last changed.
	updated time.Time
	// tooOld is the version of an API server that doesn't know conditions.
	tooOld string
}

// watchInterval is how long to wait before watching the configuration again. The API
// server ends every watch after a while.
const watchInterval = 5 * time.Second

// activationTime is how long API servers may take to notice a new configuration.
const activationTime = 5 * time.Second

// enforcementError is a reason why rules aren't enforced.
type enforcementError struct {
	reason string
	err    error
}

func (p *enforcementError) Error() string { return p.err.Error() }
func (p *enforcementError) Unwrap() error { return p.err }

func notUpdated(err error) error {
	return &enforcementError{policyv1alpha1.ReasonConfigurationNotUpdated, err}
}

// reconcile returns when to do it again.
func (r *reconciler) reconcile(ctx context.Context) (time.Duration, error) {
	var list policyv1alpha1.RuleList
	if err := r.reader.List(ctx, &list); err != nil {
		return 0, fmt.Errorf("listing the rules: %w", err)
	}
	s := scope{excludedNamespaces: r.ExcludedNamespaces, ownNamespace: r.Namespace}
	for i := range list.Items {
		s.rules = append(s.rules, &list.Items[i])
	}
	notBlocking, err := r.update(ctx, &s)
	if err := errors.Join(err, r.report(ctx, s, notBlocking, err)); err != nil {
		return 0, err // it is repeated anyway
	}
	if left := activationTime - r.now().Sub(r.updated); left > 0 {
		return left, nil
	}
	return checkInterval, nil
}

// update writes the configuration. One thing that goes wrong must not stop the others:
// without a certificate, nothing at all would work after a while, and a rule that can't
// be expressed must not keep others from being enforced. It returns the names of rules
// that don't block although they should. An error can mean that some of it was done.
func (r *reconciler) update(ctx context.Context, s *scope) (notBlocking []string, err error) {
	if r.ConfigurationName == "" {
		return nil, nil
	}
	if r.tooOld != "" {
		// Trying again would block what recovers a cluster for a moment.
		if version, err := r.discovery.ServerVersion(); err != nil || version.String() == r.tooOld {
			return nil, errTooOld()
		}
		r.tooOld = ""
	}
	current := &admissionregistrationv1.ValidatingWebhookConfiguration{}
	if err := r.Client.Get(ctx, client.ObjectKey{Name: r.ConfigurationName}, current); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, &enforcementError{policyv1alpha1.ReasonConfigurationMissing, fmt.Errorf(
				"nothing is enforced, because the ValidatingWebhookConfiguration %s doesn't exist: %w", r.ConfigurationName, err)}
		}
		return nil, notUpdated(err)
	}
	s.current, s.isRead = current.Webhooks, true
	var errs []error
	bundle, err := r.bundle(ctx, current)
	if err != nil {
		errs = append(errs, err)
		if bundle = currentBundle(current); len(bundle) == 0 {
			return nil, notUpdated(err)
		}
	}
	base := current.DeepCopy()
	if err := r.own(ctx, base); err != nil {
		errs = append(errs, err)
	}
	with := func(entries []admissionregistrationv1.ValidatingWebhook) *admissionregistrationv1.ValidatingWebhookConfiguration {
		c := base.DeepCopy()
		c.Webhooks = nil
		for _, w := range entries {
			w = *w.DeepCopy()
			w.ClientConfig = r.address(w.Name)
			w.ClientConfig.CABundle = bundle
			c.Webhooks = append(c.Webhooks, w)
		}
		return c
	}

	// From the best to what is needed at least. What isn't there doesn't make a difference.
	candidates := []*admissionregistrationv1.ValidatingWebhookConfiguration{with(current.Webhooks)}
	if err := r.readGroups(ctx, s); err != nil {
		errs = append(errs, notUpdated(err))
	} else {
		var entries []admissionregistrationv1.ValidatingWebhook
		entries, notBlocking = s.webhooks()
		last := candidates[0]
		candidates = []*admissionregistrationv1.ValidatingWebhookConfiguration{with(entries)}
		// Blocking matters more than warnings, so they are left out first.
		hasWarnings, hasBlocking := hasEntry(entries, warningEntry), hasEntry(entries, blockingEntry)
		if hasWarnings {
			candidates = append(candidates, with(withoutEntry(entries, warningEntry)))
		}
		if hasBlocking {
			candidates = append(candidates, with(withoutEntry(entries, blockingEntry)))
		}
		if hasWarnings && hasBlocking {
			candidates = append(candidates, with(withoutEntry(withoutEntry(entries, warningEntry), blockingEntry)))
		}
		candidates = append(candidates, last)
	}
	for i, candidate := range candidates {
		err := r.write(ctx, current, candidate)
		if err == nil {
			s.current = candidate.Webhooks
			if i > 0 && i < len(candidates)-1 {
				// All rules are enforced, so this isn't an enforcementError.
				errs = []error{errors.New(errors.Join(errs...).Error())}
				if hasEntry(candidates[0].Webhooks, blockingEntry) && !hasEntry(candidate.Webhooks, blockingEntry) {
					notBlocking = nil
					for _, rule := range s.rules {
						if isEnforced(rule) && blocksOnFailure(rule) {
							notBlocking = append(notBlocking, rule.Name)
						}
					}
				}
			}
			break
		}
		errs = append(errs, err)
		if !isRejected(err) {
			break
		}
	}
	return notBlocking, errors.Join(errs...)
}

func hasEntry(entries []admissionregistrationv1.ValidatingWebhook, name string) bool {
	return len(withoutEntry(entries, name)) < len(entries)
}

func withoutEntry(entries []admissionregistrationv1.ValidatingWebhook, name string) []admissionregistrationv1.ValidatingWebhook {
	return slices.DeleteFunc(slices.Clone(entries), func(w admissionregistrationv1.ValidatingWebhook) bool { return w.Name == name })
}

// write updates the configuration if something changes.
func (r *reconciler) write(ctx context.Context, current, updated *admissionregistrationv1.ValidatingWebhookConfiguration) error {
	if equality.Semantic.DeepEqual(current.Webhooks, updated.Webhooks) &&
		equality.Semantic.DeepEqual(current.OwnerReferences, updated.OwnerReferences) {
		return nil
	}
	if err := r.Client.Update(ctx, updated); err != nil {
		return notUpdated(fmt.Errorf("updating the webhook configuration: %w", err))
	}
	r.updated = r.now()
	log.FromContext(ctx).Info("Updated the webhook configuration", "entries", len(updated.Webhooks))
	return r.checkConditions(ctx, updated)
}

// isRejected reports whether the API server will never accept the configuration.
func isRejected(err error) bool {
	return apierrors.IsInvalid(err) || apierrors.IsBadRequest(err) || apierrors.IsRequestEntityTooLargeError(err) ||
		strings.Contains(err.Error(), "request is too large") // by etcd, which has no reason for it
}

func errTooOld() error {
	return &enforcementError{policyv1alpha1.ReasonKubernetesTooOld, errors.New("nothing is enforced, because webhooks need Kubernetes 1.30 or newer")}
}

// checkConditions removes the entries again if the API server is too old for
// conditions, which it then drops silently. Blocking without them could keep the
// cluster from recovering.
func (r *reconciler) checkConditions(ctx context.Context, configuration *admissionregistrationv1.ValidatingWebhookConfiguration) error {
	if !slices.ContainsFunc(configuration.Webhooks, func(w admissionregistrationv1.ValidatingWebhook) bool { return len(w.MatchConditions) == 0 }) {
		return nil
	}
	configuration.Webhooks = nil
	if err := r.Client.Update(ctx, configuration); err != nil {
		return errors.Join(errTooOld(), err)
	}
	version, err := r.discovery.ServerVersion()
	if err != nil {
		return errors.Join(errTooOld(), err)
	}
	r.tooOld = version.String()
	return errTooOld()
}

// report writes the condition Enforced. err is what update returned.
func (r *reconciler) report(ctx context.Context, s scope, notBlocking []string, err error) error {
	missing := map[string]int{}
	var errs []error
	for _, rule := range s.rules {
		var condition *metav1.Condition
		if isEnforced(rule) {
			condition = r.enforcement(s, rule, slices.Contains(notBlocking, rule.Name), err)
			if condition.Status == metav1.ConditionFalse || condition.Reason == policyv1alpha1.ReasonActiveWithoutBlocking ||
				condition.Reason == policyv1alpha1.ReasonConfigurationNotUpdated {
				missing[condition.Reason]++
			}
		}
		change := func(status *policyv1alpha1.RuleStatus) {
			if condition == nil {
				meta.RemoveStatusCondition(&status.Conditions, policyv1alpha1.ConditionEnforced)
				return
			}
			meta.SetStatusCondition(&status.Conditions, *condition)
		}
		wanted := rule.Status.DeepCopy()
		if change(wanted); equality.Semantic.DeepEqual(*wanted, rule.Status) {
			continue
		}
		if err := rulestatus.Update(ctx, r.Client, rule.DeepCopy(), change); err != nil {
			errs = append(errs, fmt.Errorf("writing the status of the rule %s: %w", rule.Name, err))
		}
	}
	metrics.NotEnforced(missing)
	return errors.Join(errs...)
}

func (r *reconciler) enforcement(s scope, rule *policyv1alpha1.Rule, notBlocking bool, err error) *metav1.Condition {
	c := &metav1.Condition{
		Type: policyv1alpha1.ConditionEnforced, Status: metav1.ConditionFalse, ObservedGeneration: rule.Generation,
	}
	known := meta.FindStatusCondition(rule.Status.Conditions, c.Type)
	isKnown := known != nil && known.Status == metav1.ConditionTrue && known.ObservedGeneration == rule.Generation
	switch p, ok := errors.AsType[*enforcementError](err); {
	case r.ConfigurationName == "":
		c.Reason, c.Message = policyv1alpha1.ReasonWebhookDisabled, "The manager runs without -webhook-configuration, so nothing is enforced."
	case ok && p.reason != policyv1alpha1.ReasonConfigurationNotUpdated:
		c.Reason, c.Message = p.reason, message(p)
	case r.NoEngine != "" && r.Engine == nil:
		c.Reason, c.Message = policyv1alpha1.ReasonJudgesNotConfigured, "There are no judges: "+r.NoEngine+"."
	case s.groups != nil && !s.isServed(rule):
		c.Reason, c.Message = policyv1alpha1.ReasonGroupsNotServed, "The cluster has none of the rule's API groups."
	case ok && !s.isRead:
		c.Status, c.Reason, c.Message = metav1.ConditionUnknown, p.reason, "The webhook configuration couldn't be read: "+message(p)
	// What was true before doesn't count: somebody may have changed the configuration.
	case ok && !s.inEffect(rulesEntry, rule, r.address):
		c.Reason, c.Message = p.reason, "The webhook configuration doesn't cover this version of the rule and couldn't be updated: "+message(p)
	case ok && blocksOnFailure(rule) && !s.inEffect(blockingEntry, rule, r.address):
		c.Status, c.Reason, c.Message = metav1.ConditionTrue, policyv1alpha1.ReasonActiveWithoutBlocking,
			"Violations are rejected, but nothing is blocked while dot-policy is down, because the webhook configuration couldn't be updated: "+message(p)
	case !isKnown && r.now().Sub(r.updated) < activationTime:
		c.Status, c.Reason, c.Message = metav1.ConditionUnknown, policyv1alpha1.ReasonActivating,
			"The API servers were told about the rule a moment ago."
	case notBlocking:
		c.Status, c.Reason, c.Message = metav1.ConditionTrue, policyv1alpha1.ReasonActiveWithoutBlocking,
			"Violations are rejected, but nothing is blocked while dot-policy is down: the rules with onJudgeFailure: Block are together "+
				"too big for the webhook configuration. Use fewer or simpler ones."
	default:
		c.Status, c.Reason, c.Message = metav1.ConditionTrue, policyv1alpha1.ReasonActive, "Violations are rejected at admission."
	}
	return c
}

// message shortens an error for a status.
func message(err error) string {
	text := err.Error()
	return sentence(limit(strings.ToUpper(text[:1])+text[1:], 1000))
}

// currentBundle returns what the API server trusts now.
func currentBundle(configuration *admissionregistrationv1.ValidatingWebhookConfiguration) []byte {
	for _, w := range configuration.Webhooks {
		if len(w.ClientConfig.CABundle) > 0 {
			return w.ClientConfig.CABundle
		}
	}
	return nil
}

// injectedBundle returns the CA that cert-manager wrote. It is empty if cert-manager
// wasn't asked to.
func injectedBundle(configuration *admissionregistrationv1.ValidatingWebhookConfiguration) []byte {
	for annotation := range configuration.Annotations {
		if !strings.HasPrefix(annotation, "cert-manager.io/inject-") {
			continue
		}
		if bundle := currentBundle(configuration); len(bundle) > 0 {
			return bundle
		}
	}
	return nil
}

// bundle returns the certificates the API server has to trust.
func (r *reconciler) bundle(ctx context.Context, configuration *admissionregistrationv1.ValidatingWebhookConfiguration) ([]byte, error) {
	if r.CertDir != "" {
		if injected := injectedBundle(configuration); len(injected) > 0 {
			return injected, nil
		}
		data, err := os.ReadFile(r.CertDir + "/ca.crt")
		if err != nil {
			return nil, fmt.Errorf("reading the CA of the webhook's certificate: %w", err)
		}
		if len(parseBundle(data)) == 0 {
			return nil, errors.New("ca.crt next to the webhook's certificate has no certificate")
		}
		return data, nil
	}
	secret := client.ObjectKey{Namespace: r.Namespace, Name: r.SecretName}
	certificate, created, err := ensureCertificate(ctx, r.Client, secret, r.host(), r.extraHosts, r.now())
	if err != nil {
		return nil, err
	}
	if created {
		log.FromContext(ctx).Info("Made a new certificate for the webhook", "expires", certificate.NotAfter)
	}
	return trustedBundle(certificate, configuration.Webhooks, r.now()), nil
}

func (o *Options) host() string { return o.ServiceName + "." + o.Namespace + ".svc" }

func (o *Options) address(entry string) admissionregistrationv1.WebhookClientConfig {
	path := rulesPath
	switch entry {
	case warningEntry:
		path = warningPath
	case blockingEntry:
		path = blockingPath
	}
	if o.url != "" {
		return admissionregistrationv1.WebhookClientConfig{URL: new(o.url + path)}
	}
	return admissionregistrationv1.WebhookClientConfig{Service: &admissionregistrationv1.ServiceReference{
		Namespace: o.Namespace, Name: o.ServiceName, Path: new(path), Port: new(int32(443)),
	}}
}

// readGroups adds the API groups of the cluster.
func (r *reconciler) readGroups(ctx context.Context, s *scope) error {
	groups, err := r.discovery.ServerGroups()
	if err != nil {
		return fmt.Errorf("discovering the API groups: %w", err)
	}
	// Discovery takes a moment to notice a new CRD. Its name says the group.
	definitions := newCRDList()
	if err := r.reader.List(ctx, definitions); err != nil {
		return fmt.Errorf("listing the CustomResourceDefinitions: %w", err)
	}
	s.groups = make([]string, 0, len(groups.Groups)+len(definitions.Items))
	for _, group := range groups.Groups {
		s.groups = append(s.groups, group.Name)
	}
	for _, definition := range definitions.Items {
		if _, group, ok := strings.Cut(definition.Name, "."); ok {
			s.groups = append(s.groups, group)
		}
	}
	return nil
}

// watch calls changed whenever somebody changes the webhook configuration, and when it
// starts to watch. It isn't needed for anything to work, only to notice changes at once.
func (r *reconciler) watch(ctx context.Context, c client.WithWatch, changed func()) {
	for ctx.Err() == nil {
		watcher, err := c.Watch(ctx, &admissionregistrationv1.ValidatingWebhookConfigurationList{},
			client.MatchingFields{"metadata.name": r.ConfigurationName})
		if err != nil {
			log.FromContext(ctx).Info("Can't watch the webhook configuration, so changes are noticed later", "error", err.Error())
		} else {
			for range watcher.ResultChan() {
				changed()
			}
			watcher.Stop()
		}
		select {
		case <-ctx.Done():
		case <-time.After(watchInterval):
		}
	}
}

func newCRDList() *metav1.PartialObjectMetadataList {
	list := &metav1.PartialObjectMetadataList{}
	list.SetGroupVersionKind(crdVersion.WithKind("CustomResourceDefinitionList"))
	return list
}

// isInArgoCD reports whether Argo CD tracks an object, with the annotation it uses by
// default since version 3 or the label from before. The chart and config/ don't set that
// label on the configuration.
func isInArgoCD(object client.Object) bool {
	return object.GetAnnotations()["argocd.argoproj.io/tracking-id"] != "" ||
		object.GetLabels()["app.kubernetes.io/instance"] != ""
}

// own makes Kubernetes delete the configuration together with dot-policy's namespace.
// What is left would otherwise block requests that nobody can answer any more. Argo CD
// doesn't delete objects that have an owner together with their application, so there
// the owner would have the opposite effect.
func (r *reconciler) own(ctx context.Context, configuration *admissionregistrationv1.ValidatingWebhookConfiguration) error {
	isNamespace := func(o metav1.OwnerReference) bool { return o.APIVersion == "v1" && o.Kind == "Namespace" }
	if isInArgoCD(configuration) {
		configuration.OwnerReferences = slices.DeleteFunc(configuration.OwnerReferences, isNamespace)
		return nil
	}
	var list metav1.PartialObjectMetadataList
	list.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("NamespaceList"))
	if err := r.Client.List(ctx, &list, client.MatchingFields{"metadata.name": r.Namespace}); err != nil {
		return fmt.Errorf("reading the namespace: %w", err)
	}
	if len(list.Items) != 1 {
		return fmt.Errorf("the namespace %s doesn't exist", r.Namespace)
	}
	reference := metav1.OwnerReference{APIVersion: "v1", Kind: "Namespace", Name: r.Namespace, UID: list.Items[0].UID}
	configuration.OwnerReferences = append(slices.DeleteFunc(configuration.OwnerReferences, isNamespace), reference)
	return nil
}
