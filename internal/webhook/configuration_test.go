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
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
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
	eventually(t, "the permissions", func() error { return r.reconcile(t.Context()) })
	if entries := f.configuration().Webhooks; len(entries) != 2 {
		t.Errorf("%d entries", len(entries))
	}
	// Renewing needs an update of the Secret.
	r.now = func() time.Time { return time.Now().Add(certificateLifetime) }
	if err := r.reconcile(t.Context()); err != nil {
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

func TestMissingConfiguration(t *testing.T) {
	r := &reconciler{now: time.Now}
	r.ConfigurationName, r.Client, r.Namespace = "missing", k8s, ownNamespace
	if err := r.reconcile(t.Context()); err == nil || !strings.Contains(err.Error(), "nothing is enforced") {
		t.Errorf("err = %v", err)
	}
}

func TestWebhooks(t *testing.T) {
	groups := []string{"", "apps", "authentication.k8s.io", "example.com", "policy.devopstoolkit.ai", "certificates.k8s.io"}
	s := scope{groups: groups, ownNamespace: ownNamespace, excludedNamespaces: []string{"b", "a-*", ownNamespace}}
	if got := s.webhooks(); len(got) != 0 {
		t.Errorf("without rules: %+v", got)
	}
	s.rules = []*policyv1alpha1.Rule{
		rule("audited", func(r *policyv1alpha1.RuleSpec) { r.Mode = policyv1alpha1.AuditMode }, "*"),
		rule("not-served", nil, "nobody.example.org"),
	}
	if got := s.webhooks(); len(got) != 0 {
		t.Errorf("without rules that can reject anything: %+v", got)
	}
	s.rules = append(s.rules, rule("all", nil, "*"), rule("same", nil, "*"), rule("pods", blocking("pods"), "", "apps"))
	got := s.webhooks()
	if len(got) != 2 {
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
		`[UPDATE] [""] [namespaces/finalize]`,
		`[UPDATE] [""] [pods/ephemeralcontainers pods/resize]`,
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
	if values := got[1].NamespaceSelector.MatchExpressions[0].Values; !slices.Contains(values, "kube-system") {
		t.Errorf("excluded from blocking: %q", values)
	}
}

func TestConfig(t *testing.T) {
	valid := Config{ServiceName: "s", SecretName: "x", UserConcurrency: 1, UserRate: 1, UserBurst: 1}
	if err := valid.Validate(); err != nil {
		t.Error(err)
	}
	for name, change := range map[string]func(*Config){
		"no service": func(c *Config) { c.ServiceName = "" }, "no secret": func(c *Config) { c.SecretName = "" },
		"no concurrency": func(c *Config) { c.UserConcurrency = 0 }, "no rate": func(c *Config) { c.UserRate = 0 },
		"no burst": func(c *Config) { c.UserBurst = 0 },
	} {
		c := valid
		change(&c)
		if c.Validate() == nil {
			t.Errorf("%s is accepted", name)
		}
	}
}
