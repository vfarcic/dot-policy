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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/discovery"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
)

// The webhook configuration is updated by name. Listing CRDs is for the groups that
// wildcards stand for. The permission for the Secret is in
// config/rbac/webhook_certificate_role.yaml, because it is limited to one namespace.
//
// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=validatingwebhookconfigurations,resourceNames=dot-policy-webhook,verbs=get;update
// +kubebuilder:rbac:groups=apiextensions.k8s.io,resources=customresourcedefinitions,verbs=get;list;watch

// reconciler keeps the webhook configuration and the certificate up to date.
type reconciler struct {
	Options
	reader    client.Reader // has a cache
	discovery discovery.DiscoveryInterface
	now       func() time.Time
}

func (r *reconciler) reconcile(ctx context.Context) error {
	configuration := &admissionregistrationv1.ValidatingWebhookConfiguration{}
	if err := r.Client.Get(ctx, client.ObjectKey{Name: r.ConfigurationName}, configuration); err != nil {
		if apierrors.IsNotFound(err) {
			return fmt.Errorf("nothing is enforced, because the ValidatingWebhookConfiguration %s doesn't exist: %w", r.ConfigurationName, err)
		}
		return err
	}
	bundle, err := r.bundle(ctx, configuration)
	if err != nil {
		return err
	}
	s, err := r.scope(ctx)
	if err != nil {
		return err
	}
	updated := configuration.DeepCopy()
	updated.Webhooks = s.webhooks()
	for i := range updated.Webhooks {
		w := &updated.Webhooks[i]
		w.ClientConfig = r.address(w.Name)
		w.ClientConfig.CABundle = bundle
	}
	if err := r.own(ctx, updated); err != nil {
		return err
	}
	if equality.Semantic.DeepEqual(configuration.Webhooks, updated.Webhooks) &&
		equality.Semantic.DeepEqual(configuration.OwnerReferences, updated.OwnerReferences) {
		return nil
	}
	if err := r.Client.Update(ctx, updated); err != nil {
		return fmt.Errorf("updating the webhook configuration: %w", err)
	}
	log.FromContext(ctx).Info("Updated the webhook configuration", "entries", len(updated.Webhooks))
	return r.checkConditions(ctx, updated)
}

// checkConditions removes the entries again if the API server is too old for
// conditions, which it then drops silently. Blocking without them could keep the
// cluster from recovering.
func (r *reconciler) checkConditions(ctx context.Context, configuration *admissionregistrationv1.ValidatingWebhookConfiguration) error {
	if !slices.ContainsFunc(configuration.Webhooks, func(w admissionregistrationv1.ValidatingWebhook) bool { return len(w.MatchConditions) == 0 }) {
		return nil
	}
	configuration.Webhooks = nil
	return errors.Join(errors.New("nothing is enforced, because webhooks need Kubernetes 1.30 or newer"), r.Client.Update(ctx, configuration))
}

// injectedBundle returns the CA that cert-manager wrote. It is empty if cert-manager
// wasn't asked to.
func injectedBundle(configuration *admissionregistrationv1.ValidatingWebhookConfiguration) []byte {
	for annotation := range configuration.Annotations {
		if !strings.HasPrefix(annotation, "cert-manager.io/inject-") {
			continue
		}
		for _, w := range configuration.Webhooks {
			if len(w.ClientConfig.CABundle) > 0 {
				return w.ClientConfig.CABundle
			}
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
	if entry == blockingEntry {
		path = blockingPath
	}
	if o.url != "" {
		return admissionregistrationv1.WebhookClientConfig{URL: new(o.url + path)}
	}
	return admissionregistrationv1.WebhookClientConfig{Service: &admissionregistrationv1.ServiceReference{
		Namespace: o.Namespace, Name: o.ServiceName, Path: new(path), Port: new(int32(443)),
	}}
}

func (r *reconciler) scope(ctx context.Context) (scope, error) {
	s := scope{excludedNamespaces: r.ExcludedNamespaces, ownNamespace: r.Namespace}
	var rules policyv1alpha1.RuleList
	if err := r.reader.List(ctx, &rules); err != nil {
		return s, fmt.Errorf("listing the rules: %w", err)
	}
	for i := range rules.Items {
		s.rules = append(s.rules, &rules.Items[i])
	}
	groups, err := r.discovery.ServerGroups()
	if err != nil {
		return s, fmt.Errorf("discovering the API groups: %w", err)
	}
	for _, group := range groups.Groups {
		s.groups = append(s.groups, group.Name)
	}
	// Discovery takes a moment to notice a new CRD. Its name says the group.
	definitions := newCRDList()
	if err := r.reader.List(ctx, definitions); err != nil {
		return s, fmt.Errorf("listing the CustomResourceDefinitions: %w", err)
	}
	for _, definition := range definitions.Items {
		if _, group, ok := strings.Cut(definition.Name, "."); ok {
			s.groups = append(s.groups, group)
		}
	}
	return s, nil
}

func newCRDList() *metav1.PartialObjectMetadataList {
	list := &metav1.PartialObjectMetadataList{}
	list.SetGroupVersionKind(crdVersion.WithKind("CustomResourceDefinitionList"))
	return list
}

// own makes Kubernetes delete the configuration together with dot-policy's namespace.
// What is left would otherwise block requests that nobody can answer any more.
func (r *reconciler) own(ctx context.Context, configuration *admissionregistrationv1.ValidatingWebhookConfiguration) error {
	var list metav1.PartialObjectMetadataList
	list.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("NamespaceList"))
	if err := r.Client.List(ctx, &list, client.MatchingFields{"metadata.name": r.Namespace}); err != nil {
		return fmt.Errorf("reading the namespace: %w", err)
	}
	if len(list.Items) != 1 {
		return fmt.Errorf("the namespace %s doesn't exist", r.Namespace)
	}
	reference := metav1.OwnerReference{APIVersion: "v1", Kind: "Namespace", Name: r.Namespace, UID: list.Items[0].UID}
	configuration.OwnerReferences = append(slices.DeleteFunc(configuration.OwnerReferences, func(o metav1.OwnerReference) bool {
		return o.APIVersion == reference.APIVersion && o.Kind == reference.Kind
	}), reference)
	return nil
}
