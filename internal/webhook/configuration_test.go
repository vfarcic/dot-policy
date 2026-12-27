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
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/cel-go/cel"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/yaml"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/match"
)

// certificateOf returns the certificate that a replica uses.
func certificateOf(t *testing.T, r *replica) *x509.Certificate {
	t.Helper()
	connection, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", r.port), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // only looks at it
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connection.Close() }()
	return connection.ConnectionState().PeerCertificates[0]
}

// TestRenewal replaces the certificate while requests come in, with two replicas.
func TestRenewal(t *testing.T) {
	f := start(t, nil)
	second := f.replica(freePort(t))
	f.enforce(rule("r", blocking("configmaps"), ""))
	first := certificateOf(t, f.replicas[0])
	if !first.Equal(certificateOf(t, second)) {
		t.Fatal("the replicas have different certificates")
	}

	stop, requests := make(chan struct{}), make(chan error, 1)
	go func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				requests <- nil
				return
			default:
			}
			if err := k8s.Create(t.Context(), f.configMap("x", fmt.Sprint(i)), client.DryRunAll); err != nil {
				requests <- err
				return
			}
		}
	}()

	// As good as expired.
	old, key, err := newCertificate([]string{"dot-policy-webhook.dot-policy-system.svc", localhost}, time.Now().Add(-80*24*time.Hour), certificateLifetime)
	if err != nil {
		t.Fatal(err)
	}
	secret := &corev1.Secret{}
	secretKey := client.ObjectKey{Namespace: ownNamespace, Name: secretName}
	if err := k8s.Get(t.Context(), secretKey, secret); err != nil {
		t.Fatal(err)
	}
	secret.Data[corev1.TLSCertKey], secret.Data[corev1.TLSPrivateKeyKey] = old, key
	if err := k8s.Update(t.Context(), secret); err != nil {
		t.Fatal(err)
	}
	f.create(rule("wakes-the-leader-up", on("services"), ""))
	for _, r := range f.replicas {
		eventually(t, "a new certificate", func() error {
			if certificateOf(t, r).Equal(first) {
				return fmt.Errorf("still the old one")
			}
			return nil
		})
	}
	close(stop)
	if err := <-requests; err != nil {
		t.Errorf("a request failed during the renewal: %v", err)
	}
	renewed := certificateOf(t, second)
	if left := time.Until(renewed.NotAfter); left < certificateLifetime-time.Hour {
		t.Errorf("the new one is valid for %s", left)
	}
	if err := k8s.Get(t.Context(), secretKey, secret); err != nil {
		t.Fatal(err)
	}
	if pair, err := parsePair(secret); err != nil || !pair.Leaf.Equal(renewed) {
		t.Errorf("the Secret has another certificate: %v", err)
	}
	for _, w := range f.configuration().Webhooks {
		if trusted := parseBundle(w.ClientConfig.CABundle); len(trusted) != 2 || !trusted[0].Equal(renewed) || !trusted[1].Equal(first) {
			t.Errorf("%s trusts %d certificates", w.Name, len(trusted))
		}
	}
}

// TestMountedCertificate has a certificate that somebody else renews.
func TestMountedCertificate(t *testing.T) {
	dir := t.TempDir()
	certificate, key, err := newCertificate([]string{localhost}, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"tls.crt": certificate, "tls.key": key, "ca.crt": certificate} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f := start(t, func(o *Options) { o.CertDir = dir })
	f.enforce(rule("r", on("configmaps"), ""))
	secret := &corev1.Secret{}
	if err := k8s.Get(t.Context(), client.ObjectKey{Namespace: ownNamespace, Name: secretName}, secret); err != nil {
		t.Fatal(err)
	}
	if len(secret.Data) != 0 {
		t.Error("the Secret was used")
	}

	// What cert-manager writes is kept.
	another, _, err := newCertificate([]string{"x"}, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	c := f.configuration()
	c.Annotations = map[string]string{"cert-manager.io/inject-ca-from": "a/b"}
	c.Webhooks[0].ClientConfig.CABundle = another
	if err := k8s.Update(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	f.create(rule("blocks", blocking("services"), ""))
	eventually(t, "the second entry", func() error {
		webhooks := f.configuration().Webhooks
		if len(webhooks) != 2 {
			return fmt.Errorf("%d entries", len(webhooks))
		}
		for _, w := range webhooks {
			if string(w.ClientConfig.CABundle) != string(another) {
				t.Errorf("%s has another CA", w.Name)
			}
		}
		return nil
	})
}

func TestTrustedBundle(t *testing.T) {
	now := time.Now()
	parse := func(start time.Time) *x509.Certificate {
		data, _, err := newCertificate([]string{"x"}, start, certificateLifetime)
		if err != nil {
			t.Fatal(err)
		}
		return parseBundle(data)[0]
	}
	current, expired := parse(now), parse(now.Add(-certificateLifetime-time.Hour))
	olds := []*x509.Certificate{parse(now.Add(-1 * time.Hour)), parse(now.Add(-3 * time.Hour)), parse(now.Add(-2 * time.Hour))}
	entry := func(certificates ...*x509.Certificate) admissionregistrationv1.ValidatingWebhook {
		var w admissionregistrationv1.ValidatingWebhook
		for _, c := range certificates {
			w.ClientConfig.CABundle = append(w.ClientConfig.CABundle, trustedBundle(c, nil, now)...)
		}
		return w
	}
	got := parseBundle(trustedBundle(current, []admissionregistrationv1.ValidatingWebhook{
		entry(olds[0], expired, current), entry(olds[0], olds[1], olds[2]),
	}, now))
	want := []*x509.Certificate{current, olds[0], olds[2]}
	if !slices.EqualFunc(got, want, (*x509.Certificate).Equal) {
		t.Errorf("%d certificates, or others than expected", len(got))
	}
}

// TestPermissions runs what changes the webhook configuration with the roles in
// config/rbac, and checks the names in config/.
func TestPermissions(t *testing.T) {
	const managerName = "manager"
	f := start(t, nil)
	read := func(object any, path ...string) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(append([]string{"..", "..", "config"}, path...)...))
		if err != nil {
			t.Fatal(err)
		}
		if err := yaml.Unmarshal(data, object); err != nil {
			t.Fatal(err)
		}
	}
	clusterRole, role := &rbacv1.ClusterRole{}, &rbacv1.Role{}
	read(clusterRole, "rbac", "role.yaml")
	read(role, "rbac", "webhook_certificate_role.yaml") // the first document
	role.Namespace = ownNamespace
	f.create(clusterRole)
	f.create(role)
	subjects := []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: "User", Name: managerName}}
	f.create(&rbacv1.ClusterRoleBinding{Name: managerName, Subjects: subjects,
		RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: clusterRole.Name}})
	f.create(&rbacv1.RoleBinding{Name: managerName, Namespace: ownNamespace, Subjects: subjects,
		RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: role.Name}})
	limited := impersonate(t, managerName)

	f.replicas[0].stop()
	f.create(rule("r", blocking("configmaps"), ""))
	r := &reconciler{Options: f.options, reader: limited, discovery: discoverer(t), now: time.Now}
	r.Client = limited
	eventually(t, "the permissions", func() error { _, err := r.reconcile(t.Context()); return err })
	if entries := f.configuration().Webhooks; len(entries) != 2 {
		t.Errorf("%d entries", len(entries))
	}
	watching := rest.CopyConfig(config)
	watching.Impersonate = rest.ImpersonationConfig{UserName: managerName}
	watcher, err := client.NewWithWatch(watching, client.Options{Scheme: scheme, Mapper: k8s.RESTMapper()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	noticed := false
	r.watch(ctx, watcher, func() { noticed = true; cancel() })
	if !noticed {
		t.Error("it can't watch the configuration")
	}
	if _, err := watcher.Watch(t.Context(), &admissionregistrationv1.ValidatingWebhookConfigurationList{}); !apierrors.IsForbidden(err) {
		t.Errorf("watching all configurations: %v", err)
	}
	// Renewing needs an update of the Secret.
	r.now = func() time.Time { return time.Now().Add(certificateLifetime) }
	if _, err := r.reconcile(t.Context()); err != nil {
		t.Error(err)
	}
	if err := (&Certificate{client: limited, secret: client.ObjectKey{Namespace: ownNamespace, Name: secretName},
		configuration: configurationName, now: time.Now}).refresh(t.Context()); err != nil {
		t.Error(err)
	}
	s := &signals{client: limited, now: time.Now, last: map[string]time.Time{}}
	var stored policyv1alpha1.Rule
	if err := k8s.Get(t.Context(), client.ObjectKey{Name: "r"}, &stored); err != nil {
		t.Fatal(err)
	}
	s.write(&stored, time.Now())
	if err := k8s.Get(t.Context(), client.ObjectKey{Name: "r"}, &stored); err != nil || stored.Status.LastAdmittedUnjudged == nil {
		t.Errorf("status = %+v, %v", stored.Status, err)
	}

	for what, err := range map[string]error{
		"creating a configuration": limited.Create(t.Context(), &admissionregistrationv1.ValidatingWebhookConfiguration{Name: "x"}),
		"reading another Secret":   limited.Get(t.Context(), client.ObjectKey{Namespace: ownNamespace, Name: "x"}, &corev1.Secret{}),
		"reading Secrets elsewhere": limited.Get(t.Context(),
			client.ObjectKey{Namespace: f.namespace, Name: secretName}, &corev1.Secret{}),
	} {
		if !apierrors.IsForbidden(err) {
			t.Errorf("%s: %v", what, err)
		}
	}

	// The names the manager is told, with the prefix that config/default adds.
	arguments, err := os.ReadFile(filepath.Join("..", "..", "config", "manager", "manager.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for file, flag := range map[string]string{
		"service.yaml": "webhook-service", "configuration.yaml": "webhook-configuration", "certificate_secret.yaml": "webhook-secret",
	} {
		var object struct {
			Metadata struct{ Name string }
		}
		read(&object, "webhook", file)
		if want := "--" + flag + "=dot-policy-" + object.Metadata.Name + "\n"; !strings.Contains(string(arguments), want) {
			t.Errorf("manager.yaml has no %q", want)
		}
	}
}

// reconciler returns a reconciler that a test runs itself, instead of the manager.
func (f *fixture) reconciler(c client.Client) *reconciler {
	f.Helper()
	f.replicas[0].stop()
	r := &reconciler{Options: f.options, reader: c, discovery: discoverer(f.T), now: time.Now}
	r.Client = c
	return r
}

// enforcement returns the reason in the condition Enforced and whether it is true.
func (f *fixture) enforcement(name string) (reason string, status metav1.ConditionStatus) {
	f.Helper()
	var stored policyv1alpha1.Rule
	if err := k8s.Get(f.Context(), client.ObjectKey{Name: name}, &stored); err != nil {
		f.Fatal(err)
	}
	c := meta.FindStatusCondition(stored.Status.Conditions, policyv1alpha1.ConditionEnforced)
	if c == nil {
		return "", ""
	}
	if c.ObservedGeneration != stored.Generation || c.Message == "" {
		f.Errorf("%s: condition = %+v", name, c)
	}
	return c.Reason, c.Status
}

func (f *fixture) expectEnforcement(name, reason string, status metav1.ConditionStatus) {
	f.Helper()
	if r, s := f.enforcement(name); r != reason || s != status {
		f.Errorf("%s: Enforced is %q because of %q, want %q because of %q", name, s, r, status, reason)
	}
}

func TestEnforcedCondition(t *testing.T) {
	f := start(t, nil)
	r := f.reconciler(k8s)
	now := time.Now()
	r.now = func() time.Time { return now }
	enforced := rule("enforced", on("configmaps"), "")
	audited := meta.FindStatusCondition([]metav1.Condition{{Type: policyv1alpha1.ConditionAudited}}, policyv1alpha1.ConditionAudited)
	audited.Status, audited.Reason, audited.LastTransitionTime = metav1.ConditionTrue, policyv1alpha1.ReasonComplete, metav1.Now()
	f.create(enforced)
	enforced.Status = policyv1alpha1.RuleStatus{ObservedGeneration: 1, Conditions: []metav1.Condition{*audited}}
	if err := k8s.Status().Update(t.Context(), enforced); err != nil {
		t.Fatal(err)
	}
	f.create(rule("not-served", nil, "nobody.example.org"))
	f.create(rule("audited", func(s *policyv1alpha1.RuleSpec) { s.Mode = policyv1alpha1.AuditMode }, ""))
	reconcile := func(wantErr string) time.Duration {
		t.Helper()
		next, err := r.reconcile(t.Context())
		if wantErr == "" && err != nil || wantErr != "" && (err == nil || !strings.Contains(err.Error(), wantErr)) {
			t.Fatalf("err = %v, want %q", err, wantErr)
		}
		return next
	}

	if next := reconcile(""); next > activationTime {
		t.Errorf("looks again after %s", next)
	}
	f.expectEnforcement("enforced", policyv1alpha1.ReasonActivating, metav1.ConditionUnknown)
	f.expectEnforcement("not-served", policyv1alpha1.ReasonGroupsNotServed, metav1.ConditionFalse)
	f.expectEnforcement("audited", "", "")
	now = now.Add(activationTime)
	if next := reconcile(""); next != checkInterval {
		t.Errorf("looks again after %s", next)
	}
	f.expectEnforcement("enforced", policyv1alpha1.ReasonActive, metav1.ConditionTrue)
	if err := k8s.Get(t.Context(), client.ObjectKeyFromObject(enforced), enforced); err != nil {
		t.Fatal(err)
	}
	if len(enforced.Status.Conditions) != 2 || enforced.Status.ObservedGeneration != 1 {
		t.Errorf("audit's part is lost: %+v", enforced.Status)
	}

	// Somebody changes it, and it can't be repaired. What was true before doesn't count.
	good := f.configuration().Webhooks
	set := func(entries []admissionregistrationv1.ValidatingWebhook) {
		t.Helper()
		c := f.configuration()
		c.Webhooks = entries
		if err := k8s.Update(t.Context(), c); err != nil {
			t.Fatal(err)
		}
	}
	forbidden := apierrors.NewForbidden(admissionregistrationv1.Resource("x"), "x", errors.New("not today"))
	r.Client = interceptor.NewClient(k8s.(client.WithWatch), interceptor.Funcs{
		Update: func(context.Context, client.WithWatch, client.Object, ...client.UpdateOption) error { return forbidden },
	})
	for name, change := range map[string]func(*admissionregistrationv1.ValidatingWebhook){
		"no entries":       nil,
		"another resource": func(w *admissionregistrationv1.ValidatingWebhook) { w.Rules[0].Resources = []string{"services"} },
		"only creations":   func(w *admissionregistrationv1.ValidatingWebhook) { w.Rules[0].Operations = w.Rules[0].Operations[:1] },
		"another namespace": func(w *admissionregistrationv1.ValidatingWebhook) {
			w.NamespaceSelector.MatchLabels = map[string]string{"a": "b"}
		},
		"another address": func(w *admissionregistrationv1.ValidatingWebhook) { w.ClientConfig.URL = new("https://127.0.0.1:1/x") },
	} {
		if change == nil {
			set(nil)
		} else {
			changed := good[0].DeepCopy()
			change(changed)
			set([]admissionregistrationv1.ValidatingWebhook{*changed})
		}
		reconcile("not today")
		if reason, status := f.enforcement("enforced"); reason != policyv1alpha1.ReasonConfigurationNotUpdated || status != metav1.ConditionFalse {
			t.Errorf("%s: %s because of %s", name, status, reason)
		}
		// It is noticed when it is repaired.
		set(good)
		repaired := r.Client
		r.Client = k8s
		reconcile("")
		r.Client = repaired
		f.expectEnforcement("enforced", policyv1alpha1.ReasonActive, metav1.ConditionTrue)
	}
	r.Client = interceptor.NewClient(k8s.(client.WithWatch), interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, object client.Object, o ...client.GetOption) error {
			if _, ok := object.(*admissionregistrationv1.ValidatingWebhookConfiguration); ok {
				return forbidden
			}
			return c.Get(ctx, key, object, o...)
		},
	})
	reconcile("not today")
	f.expectEnforcement("enforced", policyv1alpha1.ReasonConfigurationNotUpdated, metav1.ConditionUnknown)

	// The API server refuses an update for another reason than its content.
	refuse := apierrors.NewForbidden(admissionregistrationv1.Resource("x"), "x", errors.New("not today"))
	r.Client = interceptor.NewClient(k8s.(client.WithWatch), interceptor.Funcs{
		Update: func(context.Context, client.WithWatch, client.Object, ...client.UpdateOption) error { return refuse },
	})
	f.create(rule("new", on("services"), ""))
	reconcile("not today")
	f.expectEnforcement("new", policyv1alpha1.ReasonConfigurationNotUpdated, metav1.ConditionFalse)
	f.expectEnforcement("enforced", policyv1alpha1.ReasonActive, metav1.ConditionTrue)

	r.Client = k8s
	r.Engine, r.NoEngine = nil, "TYPESAFE_API_KEY is not set"
	reconcile("")
	f.expectEnforcement("enforced", policyv1alpha1.ReasonJudgesNotConfigured, metav1.ConditionFalse)

	r.ConfigurationName = "missing"
	reconcile("nothing is enforced")
	f.expectEnforcement("enforced", policyv1alpha1.ReasonConfigurationMissing, metav1.ConditionFalse)
	r.ConfigurationName = ""
	reconcile("")
	f.expectEnforcement("enforced", policyv1alpha1.ReasonWebhookDisabled, metav1.ConditionFalse)

	enforced.Spec.Mode = policyv1alpha1.AuditMode
	enforced.ResourceVersion = ""
	if err := k8s.Patch(t.Context(), enforced, client.RawPatch(types.MergePatchType, []byte(`{"spec":{"mode":"Audit"}}`))); err != nil {
		t.Fatal(err)
	}
	reconcile("")
	f.expectEnforcement("enforced", "", "")
}

// TestChangedConfiguration: what somebody else does to the configuration is undone at once.
func TestChangedConfiguration(t *testing.T) {
	f := start(t, nil)
	f.enforce(rule("r", on("configmaps"), ""))
	for range 2 {
		c := f.configuration()
		c.Webhooks = nil
		if err := k8s.Update(t.Context(), c); err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		f.waitForConfiguration(1)
		if took := time.Since(started); took > 5*time.Second {
			t.Errorf("it takes %s", took)
		}
	}
}

// TestOldKubernetes has an API server that drops the conditions, as before 1.30.
func TestOldKubernetes(t *testing.T) {
	f := start(t, nil)
	old := interceptor.NewClient(k8s.(client.WithWatch), interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, object client.Object, o ...client.UpdateOption) error {
			if configuration, ok := object.(*admissionregistrationv1.ValidatingWebhookConfiguration); ok {
				for i := range configuration.Webhooks {
					configuration.Webhooks[i].MatchConditions = nil
				}
			}
			return c.Update(ctx, object, o...)
		},
	})
	r := f.reconciler(old)
	f.create(rule("r", blocking("configmaps"), ""))
	for range 2 {
		if _, err := r.reconcile(t.Context()); err == nil || !strings.Contains(err.Error(), "Kubernetes 1.30") {
			t.Fatalf("err = %v", err)
		}
		if entries := f.configuration().Webhooks; len(entries) != 0 {
			t.Fatalf("%d entries are left", len(entries))
		}
		f.expectEnforcement("r", policyv1alpha1.ReasonKubernetesTooOld, metav1.ConditionFalse)
	}
	// After an upgrade.
	r.tooOld, r.Client = "v1.29.0", k8s
	if _, err := r.reconcile(t.Context()); err != nil || len(f.configuration().Webhooks) != 2 {
		t.Errorf("err = %v, %d entries", err, len(f.configuration().Webhooks))
	}
}

// TestManyRules has more than fits into an expression. The API server has the last word.
func TestManyRules(t *testing.T) {
	f := start(t, nil)
	s := scope{ownNamespace: ownNamespace, excludedNamespaces: match.DefaultExcludedNamespaces(ownNamespace), groups: []string{"", appsv1.GroupName}}
	for i := range 1000 {
		s.groups = append(s.groups, fmt.Sprintf("group-%d.services.of-a-provider.example.com", i))
	}
	write := func(what string) (notBlocking []string) {
		t.Helper()
		var entries []admissionregistrationv1.ValidatingWebhook
		entries, notBlocking = s.webhooks()
		c := f.configuration()
		if len(c.Webhooks) != 0 {
			t.Fatal("somebody else writes the configuration")
		}
		for i := range entries {
			entries[i].ClientConfig.URL = new("https://127.0.0.1:1/" + entries[i].Name)
		}
		c.Webhooks = entries
		if err := k8s.Update(t.Context(), c, client.DryRunAll); err != nil {
			t.Errorf("%s: %.500v", what, err)
		}
		if len(entries) != 2 {
			t.Errorf("%s: %d entries", what, len(entries))
		}
		return notBlocking
	}
	f.replicas[0].stop()
	for i := range 50 {
		s.rules = append(s.rules, rule(fmt.Sprintf("rule-%02d", i), func(r *policyv1alpha1.RuleSpec) {
			r.OnJudgeFailure = policyv1alpha1.BlockOnJudgeFailure
			r.Match.Resources = []string{fmt.Sprintf("kind-%d", i), "buckets"}
			r.Match.Namespaces.Exclude = []string{fmt.Sprintf("team-%d-*", i)}
		}, "*.example.com"))
	}
	if left := write("50 rules, 1,000 groups"); len(left) != 0 {
		t.Errorf("%d rules don't block", len(left))
	}
	for i, r := range s.rules {
		for j := range 40 {
			r.Spec.Match.Namespaces.Exclude = append(r.Spec.Match.Namespaces.Exclude, fmt.Sprintf("a-long-name-of-a-namespace-with-many-letters-%d-%d", i, j))
		}
	}
	if left := write("too much"); len(left) == 0 || len(left) == 50 {
		t.Errorf("%d rules don't block, want some", len(left))
	}
	// Listed one by one.
	for i, r := range s.rules {
		r.Spec.Match.APIGroups, r.Spec.Match.Namespaces.Exclude = slices.Clone(s.groups[i*10:i*10+100]), nil
	}
	write("lists of groups")
}

// TestRejectedConfiguration: what the API server doesn't accept must not keep the
// certificate and the other entry from being updated.
func TestRejectedConfiguration(t *testing.T) {
	f := start(t, nil)
	var rejects func(*admissionregistrationv1.ValidatingWebhookConfiguration) bool
	picky := interceptor.NewClient(k8s.(client.WithWatch), interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, object client.Object, o ...client.UpdateOption) error {
			if configuration, ok := object.(*admissionregistrationv1.ValidatingWebhookConfiguration); ok && rejects(configuration) {
				return apierrors.NewInvalid(admissionregistrationv1.SchemeGroupVersion.WithKind("X").GroupKind(), "x", nil)
			}
			return c.Update(ctx, object, o...)
		},
	})
	r := f.reconciler(picky)
	f.create(rule("r", blocking("configmaps"), ""))
	rejects = func(c *admissionregistrationv1.ValidatingWebhookConfiguration) bool { return len(c.Webhooks) > 1 }
	if _, err := r.reconcile(t.Context()); err == nil {
		t.Error("no error")
	}
	entries := f.configuration().Webhooks
	if len(entries) != 1 || entries[0].Name != rulesEntry {
		t.Fatalf("%d entries", len(entries))
	}
	r.updated = time.Time{}
	if _, err := r.reconcile(t.Context()); err == nil {
		t.Error("no error")
	}
	f.expectEnforcement("r", policyv1alpha1.ReasonActiveWithoutBlocking, metav1.ConditionTrue)

	// Nothing new is accepted, but the certificate has to be renewed.
	f.create(rule("s", on("services"), ""))
	rejects = func(c *admissionregistrationv1.ValidatingWebhookConfiguration) bool {
		return len(c.Webhooks) != 1 || len(c.Webhooks[0].Rules) != len(entries[0].Rules) || !equality.Semantic.DeepEqual(c.Webhooks[0].Rules, entries[0].Rules)
	}
	r.now = func() time.Time { return time.Now().Add(certificateLifetime) }
	if _, err := r.reconcile(t.Context()); err == nil {
		t.Error("no error")
	}
	if renewed := f.configuration().Webhooks[0].ClientConfig.CABundle; string(renewed) == string(entries[0].ClientConfig.CABundle) {
		t.Error("the certificate isn't renewed")
	}
	f.expectEnforcement("s", policyv1alpha1.ReasonConfigurationNotUpdated, metav1.ConditionFalse)
}

// TestRejectedEntries: an entry that the API server refuses costs only that entry. Rules in
// Audit mode must not cost those that are enforced anything.
func TestRejectedEntries(t *testing.T) {
	for name, c := range map[string]struct {
		refused, left []string
		reason        string
	}{
		"warnings": {[]string{warningEntry}, []string{rulesEntry, blockingEntry}, policyv1alpha1.ReasonActive},
		"blocking": {[]string{blockingEntry}, []string{rulesEntry, warningEntry}, policyv1alpha1.ReasonActiveWithoutBlocking},
		"both":     {[]string{warningEntry, blockingEntry}, []string{rulesEntry}, policyv1alpha1.ReasonActiveWithoutBlocking},
	} {
		t.Run(name, func(t *testing.T) {
			f := start(t, nil)
			r := f.reconciler(interceptor.NewClient(k8s.(client.WithWatch), interceptor.Funcs{
				Update: func(ctx context.Context, w client.WithWatch, object client.Object, o ...client.UpdateOption) error {
					configuration, ok := object.(*admissionregistrationv1.ValidatingWebhookConfiguration)
					if ok && slices.ContainsFunc(c.refused, func(entry string) bool { return hasEntry(configuration.Webhooks, entry) }) {
						return apierrors.NewInvalid(admissionregistrationv1.SchemeGroupVersion.WithKind("X").GroupKind(), "x", nil)
					}
					return w.Update(ctx, object, o...)
				},
			}))
			f.create(rule("r", blocking("configmaps"), ""))
			f.create(auditing("audited"))
			for range 2 {
				if _, err := r.reconcile(t.Context()); err == nil {
					t.Error("no error")
				}
				r.updated = time.Time{}
			}
			entries := f.configuration().Webhooks
			left := make([]string, len(entries))
			for i, entry := range entries {
				left[i] = entry.Name
			}
			if !slices.Equal(left, c.left) {
				t.Errorf("entries = %q, want %q", left, c.left)
			}
			f.expectEnforcement("r", c.reason, metav1.ConditionTrue)
			f.expectEnforcement("audited", "", "")
		})
	}
}

// TestCovers compares the expression for the entry that blocks with what the handler
// does.
func TestCovers(t *testing.T) {
	excluded := []string{"kube-*", ownNamespace}
	groups := []string{"", appsv1.GroupName, "a.example.com", "example.com"}
	matches := []policyv1alpha1.RuleMatch{
		{APIGroups: []string{""}}, {APIGroups: []string{"*.example.com", "apps"}},
		{APIGroups: []string{"", appsv1.GroupName}, Resources: []string{podResource, namespaceResource}},
		{APIGroups: []string{""}, Scope: policyv1alpha1.NamespacedScope}, {APIGroups: []string{""}, Scope: policyv1alpha1.ClusterScope},
		{APIGroups: []string{""}, Namespaces: policyv1alpha1.NamespaceMatch{Exclude: []string{"team-*", "b.c"}}},
	}
	env, err := cel.NewEnv(cel.Variable("request", cel.DynType))
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range matches {
		s := scope{excludedNamespaces: excluded, groups: groups}
		expression, _, _ := s.coveredByBlocking([]*policyv1alpha1.Rule{rule("r", func(r *policyv1alpha1.RuleSpec) { r.Match = m })})
		ast, issues := env.Compile(expression)
		if issues.Err() != nil {
			t.Fatalf("%s: %v", expression, issues.Err())
		}
		program, err := env.Program(ast)
		if err != nil {
			t.Fatal(err)
		}
		for _, group := range groups {
			for _, resource := range []string{podResource, namespaceResource, "nodes"} {
				for _, namespace := range []string{"", "a", kubeSystem, "team-1", "b.c", "bxc", ownNamespace} {
					request := map[string]any{"resource": map[string]any{"group": group, "resource": resource}}
					inNamespace := namespace != "" && (resource != namespaceResource || group != "")
					if namespace != "" {
						request["namespace"] = namespace // as the API server does it for Namespaces too
					}
					r := match.Resource{Group: group, Resource: resource, Namespaced: inNamespace}
					if inNamespace {
						r.Namespace = namespace
					}
					got, _, err := program.Eval(map[string]any{"request": request})
					if err != nil {
						t.Fatalf("%s: %v", expression, err)
					}
					if want := match.Covers(m, r, excluded); got.Value() != want {
						t.Errorf("%+v, %+v: the expression says %v, the handler %v", m, r, got.Value(), want)
					}
				}
			}
		}
	}
}

func TestWebhooks(t *testing.T) {
	groups := []string{"", "apps", "authentication.k8s.io", "example.com", "policy.devopstoolkit.ai", "certificates.k8s.io"}
	s := scope{groups: groups, ownNamespace: ownNamespace, excludedNamespaces: []string{"b", "a-*", ownNamespace}}
	if got, _ := s.webhooks(); len(got) != 0 {
		t.Errorf("without rules: %+v", got)
	}
	s.rules = []*policyv1alpha1.Rule{
		rule("audited", func(r *policyv1alpha1.RuleSpec) { r.Mode = policyv1alpha1.AuditMode }, "*"),
		rule("not-served", nil, "nobody.example.org"),
	}
	// The rule in Audit mode says Block, but must not get into the entry for that.
	s.rules[0].Spec.OnJudgeFailure = policyv1alpha1.BlockOnJudgeFailure
	warning, _ := s.webhooks()
	if len(warning) != 1 || warning[0].Name != warningEntry || *warning[0].FailurePolicy != admissionregistrationv1.Ignore ||
		*warning[0].TimeoutSeconds != 5 {
		t.Errorf("without rules that can reject anything: %+v", warning)
	}
	s.rules = append(s.rules, rule("all", nil, "*"), rule("same", nil, "*"), rule("pods", blocking("pods"), "", "apps"))
	got, _ := s.webhooks()
	if len(got) != 3 || !equality.Semantic.DeepEqual(got[2], warning[0]) {
		t.Fatalf("%d entries", len(got))
	}
	if *got[0].FailurePolicy != admissionregistrationv1.Ignore || *got[1].FailurePolicy != admissionregistrationv1.Fail {
		t.Error("wrong failure policies")
	}
	describe := func(w admissionregistrationv1.ValidatingWebhook) []string {
		list := make([]string, 0, len(w.Rules))
		for _, r := range w.Rules {
			list = append(list, fmt.Sprintf("%v %q %v", r.Operations, r.APIGroups, r.Resources))
		}
		return list
	}
	want := []string{
		`[CREATE UPDATE] ["" "apps" "certificates.k8s.io" "example.com"] [*]`,
		`[UPDATE] ["" "apps" "certificates.k8s.io"] [*/status]`,
		`[UPDATE] ["certificates.k8s.io"] [certificatesigningrequests/approval]`,
		`[UPDATE] [""] [namespaces/finalize pods/ephemeralcontainers pods/resize]`,
		`[CREATE UPDATE] ["" "apps"] [pods]`,
		`[UPDATE] ["" "apps"] [pods/status]`,
	}
	list := describe(got[0])
	slices.Sort(list)
	slices.Sort(want)
	if !slices.Equal(list, want) {
		t.Errorf("rules:\n%s\nwant\n%s", strings.Join(list, "\n"), strings.Join(want, "\n"))
	}
	if values := got[0].NamespaceSelector.MatchExpressions[0].Values; !slices.Equal(values, []string{"b", ownNamespace}) {
		t.Errorf("excluded: %q", values)
	}
	if values := got[1].NamespaceSelector.MatchExpressions[0].Values; !slices.Contains(values, kubeSystem) {
		t.Errorf("excluded from blocking: %q", values)
	}
}

// TestInEffect: a rule with wildcards isn't enforced for a group that is new.
func TestInEffect(t *testing.T) {
	r := rule("r", blocking("a", "b"), "*.example.com")
	other := rule("other", nil, "apps")
	address := func(string) admissionregistrationv1.WebhookClientConfig {
		return admissionregistrationv1.WebhookClientConfig{URL: new("https://x")}
	}
	s := scope{ownNamespace: ownNamespace, rules: []*policyv1alpha1.Rule{r, other}, groups: []string{"x.example.com", appsv1.GroupName}}
	s.current, _ = s.webhooks()
	for i := range s.current {
		s.current[i].ClientConfig = address("")
		s.current[i].ClientConfig.CABundle = []byte("x")
	}
	check := func(what string, r *policyv1alpha1.Rule, entry string, want bool) {
		t.Helper()
		if got := s.inEffect(entry, r, address); got != want {
			t.Errorf("%s, %s: %v", what, entry, got)
		}
	}
	for _, entry := range []string{rulesEntry, blockingEntry} {
		check("as written", r, entry, true)
	}
	check("doesn't block", other, blockingEntry, false)
	check("all resources", rule("r", blocking(), "*.example.com"), rulesEntry, false)
	s.groups = append(s.groups, "y.example.com")
	for _, entry := range []string{rulesEntry, blockingEntry} {
		check("a new group", r, entry, false)
	}
	check("a new group for others", other, rulesEntry, true)
	s.groups = nil
	check("without discovery", r, rulesEntry, true)
}

func TestConfig(t *testing.T) {
	valid := Config{ServiceName: "s", SecretName: "x", Users: Limits{1, 1, 1}, ServiceAccounts: Limits{1, 1, 1}}
	if err := valid.Validate(); err != nil {
		t.Error(err)
	}
	for name, change := range map[string]func(*Config){
		"no service": func(c *Config) { c.ServiceName = "" }, "no secret": func(c *Config) { c.SecretName = "" },
		"no concurrency": func(c *Config) { c.Users.Concurrency = 0 }, "no rate": func(c *Config) { c.ServiceAccounts.Rate = 0 },
		"no burst": func(c *Config) { c.Users.Burst = 0 },
	} {
		c := valid
		change(&c)
		if c.Validate() == nil {
			t.Errorf("%s is accepted", name)
		}
	}
}

// TestOwner: Argo CD doesn't delete what has an owner, so the configuration would stay
// behind when its application is deleted.
func TestOwner(t *testing.T) {
	r := &reconciler{}
	r.Client, r.Namespace = k8s, ownNamespace
	for name, c := range map[string]struct {
		annotations, labels map[string]string
		owned               bool
	}{
		"Helm":               {annotations: map[string]string{"meta.helm.sh/release-name": "x"}, owned: true},
		"Argo CD":            {annotations: map[string]string{"argocd.argoproj.io/tracking-id": "x"}},
		"Argo CD with label": {labels: map[string]string{"app.kubernetes.io/instance": "x"}},
	} {
		configuration := &admissionregistrationv1.ValidatingWebhookConfiguration{}
		if err := r.own(t.Context(), configuration); err != nil || len(configuration.OwnerReferences) != 1 {
			t.Fatalf("owners = %+v, %v", configuration.OwnerReferences, err)
		}
		// Argo CD can take over later.
		configuration.Annotations, configuration.Labels = c.annotations, c.labels
		if err := r.own(t.Context(), configuration); err != nil || len(configuration.OwnerReferences) == 1 != c.owned {
			t.Errorf("%s: owners = %+v, %v", name, configuration.OwnerReferences, err)
		}
	}
}
