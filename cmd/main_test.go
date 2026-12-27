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

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
)

// TestManager runs the real binary, so that a dependency update that compiles but
// fails at startup doesn't pass CI. TestStarts in test/chart runs it as the chart does, with
// its flags, permissions and two replicas.
func TestManager(t *testing.T) {
	env := &envtest.Environment{
		CRDDirectoryPaths: []string{
			filepath.Join("..", "config", "crd", "bases"), filepath.Join("..", "internal", "audit", "testdata", "reports"),
		},
		ErrorIfCRDPathMissing: true,
	}
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Errorf("stopping envtest: %v", err)
		}
	})
	config, err := env.Start()
	if err != nil {
		t.Fatalf("starting envtest (run through `make test`): %v", err)
	}
	k8s, err := client.New(config, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	kubeconfig := filepath.Join(dir, "kubeconfig")
	if err := os.WriteFile(kubeconfig, env.KubeConfig, 0o600); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(dir, "manager")
	if out, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("building the manager: %v\n%s", err, out)
	}
	rule := &policyv1alpha1.Rule{Spec: policyv1alpha1.RuleSpec{
		Rule: "Never.", Match: policyv1alpha1.RuleMatch{APIGroups: []string{""}, Resources: []string{"namespaces"}},
	}}
	rule.Name = "r"
	if err := k8s.Create(t.Context(), rule); err != nil {
		t.Fatal(err)
	}
	reason := func() string {
		if err := k8s.Get(t.Context(), client.ObjectKeyFromObject(rule), rule); err != nil {
			return err.Error()
		}
		if condition := meta.FindStatusCondition(rule.Status.Conditions, policyv1alpha1.ConditionAudited); condition != nil {
			return condition.Reason
		}
		return ""
	}

	t.Run("the cache", func(t *testing.T) { testCache(t, config, k8s) })
	t.Run("without API keys", func(t *testing.T) {
		m := startManager(t, binary, kubeconfig)
		m.wait("the status of the rule", func() bool { return reason() == policyv1alpha1.ReasonJudgesNotConfigured })
		if output := m.stop(); !strings.Contains(output, "TYPESAFE_API_KEY is not set") {
			t.Errorf("output:\n%s", output)
		}
	})
	const name = "dot-policy-webhook"
	secret := &corev1.Secret{Name: name, Namespace: corev1.NamespaceDefault}
	if err := k8s.Create(t.Context(), secret); err != nil {
		t.Fatal(err)
	}
	t.Run("with judges", func(t *testing.T) {
		judges := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"answers": {"R1": {"type": "noul", "noul": 0.9}}}`))
		}))
		defer judges.Close()
		m := startManager(t, binary, kubeconfig, "TYPESAFE_API_KEY=k", "OPENAI_API_KEY=very-secret-key",
			"DOT_POLICY_ALLOW_HTTP=true", "DOT_POLICY_JEV_URL="+judges.URL,
			"DOT_POLICY_NAMESPACE=default", "DOT_POLICY_WEBHOOK_SECRET="+name)
		m.wait("a complete audit", func() bool { return reason() == policyv1alpha1.ReasonComplete })
		// The system namespaces are cluster-scoped objects, so they are covered.
		if *rule.Status.Covered < 4 || *rule.Status.Violations != 0 {
			t.Errorf("status = %+v", rule.Status)
		}
		output := m.stop()
		if !strings.Contains(output, "sent unencrypted") || strings.Contains(output, "very-secret-key") {
			t.Errorf("output:\n%s", output)
		}
	})
	t.Run("without the LLM", func(t *testing.T) {
		judges := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/systemone" {
				t.Errorf("a request to %s", r.URL.Path)
			}
			_, _ = w.Write([]byte(`{"answers": {"R1": {"type": "noul", "noul": 0.4}}}`))
		}))
		defer judges.Close()
		m := startManager(t, binary, kubeconfig, "TYPESAFE_API_KEY=k", "DOT_POLICY_WITHOUT_LLM=true",
			"DOT_POLICY_ALLOW_HTTP=true", "DOT_POLICY_JEV_URL="+judges.URL, "DOT_POLICY_LLM_URL="+judges.URL,
			"DOT_POLICY_NAMESPACE=default", "DOT_POLICY_WEBHOOK_SECRET="+name)
		m.wait("violations", func() bool {
			return reason() == policyv1alpha1.ReasonComplete && rule.Status.Violations != nil && *rule.Status.Violations >= 4
		})
		if output := m.stop(); !strings.Contains(output, "Judging without an LLM") {
			t.Errorf("output:\n%s", output)
		}
	})
	t.Run("with the webhook", func(t *testing.T) {
		configuration := &admissionregistrationv1.ValidatingWebhookConfiguration{Name: name}
		if err := k8s.Create(t.Context(), configuration); err != nil {
			t.Fatal(err)
		}
		rule.Spec.Mode = policyv1alpha1.EnforceMode
		if err := k8s.Update(t.Context(), rule); err != nil {
			t.Fatal(err)
		}
		m := startManager(t, binary, kubeconfig, "DOT_POLICY_WEBHOOK_CONFIGURATION="+name, "DOT_POLICY_WEBHOOK_SECRET="+name,
			"DOT_POLICY_NAMESPACE=default", "DOT_POLICY_WEBHOOK_PORT="+strings.TrimPrefix(freeAddr(t), "127.0.0.1:"))
		m.wait("a webhook", func() bool {
			err := k8s.Get(t.Context(), client.ObjectKeyFromObject(configuration), configuration)
			return err == nil && len(configuration.Webhooks) == 1 && len(configuration.Webhooks[0].ClientConfig.CABundle) > 0
		})
		m.stop()
		// Audit and the webhook share it.
		if err := k8s.Get(t.Context(), client.ObjectKeyFromObject(secret), secret); err != nil {
			t.Fatal(err)
		}
		for _, entry := range []string{"audit-key", "audit-judgments", corev1.TLSCertKey, corev1.TLSPrivateKeyKey} {
			if len(secret.Data[entry]) == 0 {
				t.Errorf("the Secret has no %s", entry)
			}
		}
	})
	t.Run("without an API server", func(t *testing.T) { testUnreachable(t, binary, config, env.KubeConfig) })
	t.Run("invalid settings", func(t *testing.T) {
		for _, variable := range []string{
			"DOT_POLICY_AUDIT_INTERVAL=1s", "DOT_POLICY_AUDIT_MAX_JUDGMENTS_PER_DAY=0",
			"DOT_POLICY_EXCLUDED_NAMESPACES=Not_One", "DOT_POLICY_REDACT_PATHS=a..b",
			"DOT_POLICY_THRESHOLD=high", "DOT_POLICY_JEV_URL=http://example.com",
			"DOT_POLICY_WEBHOOK_CONFIGURATION=x", // without a namespace
		} {
			command := exec.Command(binary, "--kubeconfig="+kubeconfig, "--health-probe-bind-address=0")
			command.Env = append(environment(), "TYPESAFE_API_KEY=k", "OPENAI_API_KEY=k", variable)
			if out, err := command.CombinedOutput(); err == nil {
				t.Errorf("%s is accepted:\n%s", variable, out)
			}
		}
	})
}

// testCache checks that the manager doesn't keep what users can fill without a limit.
func testCache(t *testing.T, config *rest.Config, k8s client.Client) {
	big := metav1.ObjectMeta{
		Name: "big", Annotations: map[string]string{"a": strings.Repeat("x", 200_000)}, Labels: map[string]string{"b": "c"},
		OwnerReferences: []metav1.OwnerReference{{APIVersion: "v1", Kind: "ConfigMap", Name: "x", UID: "y"}},
	}
	exemption := &policyv1alpha1.Exemption{ObjectMeta: *big.DeepCopy(), Spec: policyv1alpha1.ExemptionSpec{
		Rules: []string{"r"}, Reason: "Why.",
		Resources: []policyv1alpha1.ExemptedResource{{Resource: "configmaps", Name: "x"}},
	}}
	exemption.Namespace = corev1.NamespaceDefault
	rule := &policyv1alpha1.Rule{ObjectMeta: *big.DeepCopy(), Spec: policyv1alpha1.RuleSpec{
		Rule: "Never.", Match: policyv1alpha1.RuleMatch{APIGroups: []string{""}, Resources: []string{"nodes"}},
	}}
	options := cacheOptions()
	options.Scheme = scheme
	cached, err := cache.New(config, options)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = cached.Start(t.Context()) }()
	for _, object := range []client.Object{exemption, rule} {
		if err := k8s.Create(t.Context(), object); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := k8s.Delete(context.Background(), object); err != nil {
				t.Error(err)
			}
		}()
	}
	var exemptions policyv1alpha1.ExemptionList
	var rules policyv1alpha1.RuleList
	if err := errors.Join(cached.List(t.Context(), &exemptions), cached.List(t.Context(), &rules)); err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(rules.Items, func(r policyv1alpha1.Rule) bool { return r.Name == rule.Name })
	if len(exemptions.Items) != 1 || i < 0 {
		t.Fatalf("%d exemptions, the rule is number %d", len(exemptions.Items), i)
	}
	for _, o := range []client.Object{&exemptions.Items[0], &rules.Items[i]} {
		if len(o.GetAnnotations())+len(o.GetLabels())+len(o.GetManagedFields())+
			len(o.GetOwnerReferences())+len(o.GetFinalizers()) != 0 {
			t.Errorf("%T keeps metadata that nothing needs", o)
		}
		if o.GetUID() == "" || o.GetGeneration() == 0 {
			t.Errorf("%T lost metadata that is needed", o)
		}
	}
	if exemptions.Items[0].Spec.Reason != exemption.Spec.Reason || rules.Items[i].Spec.Rule != rule.Spec.Rule {
		t.Error("the spec changed")
	}
}

// testUnreachable starts the manager before the API server, as after a restart of all nodes.
func testUnreachable(t *testing.T, binary string, config *rest.Config, kubeconfig []byte) {
	addr := freeAddr(t)
	target, err := url.Parse(config.Host)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(file, bytes.ReplaceAll(kubeconfig, []byte(target.Host), []byte(addr)), 0o600); err != nil {
		t.Fatal(err)
	}
	m, probes := launchManager(t, binary, file, "DOT_POLICY_WEBHOOK_CONFIGURATION=dot-policy-webhook",
		"DOT_POLICY_WEBHOOK_SECRET=dot-policy-webhook", "DOT_POLICY_NAMESPACE=default",
		"DOT_POLICY_WEBHOOK_PORT="+strings.TrimPrefix(freeAddr(t), "127.0.0.1:"))
	m.wait("a health check", func() bool { return responds(probes + "/healthz") })
	time.Sleep(2 * time.Second)
	if responds(probes + "/readyz") {
		t.Error("ready without the API server")
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		for {
			in, err := listener.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", target.Host)
			if err != nil {
				_ = in.Close()
				continue
			}
			for _, pair := range [][2]net.Conn{{in, out}, {out, in}} {
				go func() {
					_, _ = io.Copy(pair[0], pair[1])
					_ = pair[0].Close()
				}()
			}
		}
	}()
	m.wait("a ready webhook", func() bool { return responds(probes + "/readyz") })
	m.stop()
}

// TestCacheWithoutStreaming has an API server that sends whole lists, as Kubernetes 1.30, 1.31
// and 1.33 do. What the lists contain must not be in memory all at once.
func TestCacheWithoutStreaming(t *testing.T) {
	const exemptions = 2*pageSize + 5
	env := &envtest.Environment{
		CRDDirectoryPaths: []string{filepath.Join("..", "config", "crd", "bases")}, ErrorIfCRDPathMissing: true,
	}
	env.ControlPlane.GetAPIServer().Configure().Append("feature-gates", "WatchList=false")
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Errorf("stopping envtest: %v", err)
		}
	})
	config, err := env.Start()
	if err != nil {
		t.Fatalf("starting envtest (run through `make test`): %v", err)
	}
	k8s, err := client.New(config, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	for i := range exemptions {
		e := &policyv1alpha1.Exemption{Spec: policyv1alpha1.ExemptionSpec{
			Rules: []string{"r"}, Reason: "Why.",
			Resources: []policyv1alpha1.ExemptedResource{{Resource: "configmaps", Name: "x"}},
		}}
		e.Name, e.Namespace = fmt.Sprintf("e-%d", i), corev1.NamespaceDefault
		e.Annotations = map[string]string{"a": strings.Repeat("x", 10_000)}
		if err := k8s.Create(t.Context(), e); err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	pages, biggest := 0, 0
	config = rest.CopyConfig(config)
	config.Wrap(func(next http.RoundTripper) http.RoundTripper {
		return roundTrip(func(r *http.Request) (*http.Response, error) {
			response, err := next.RoundTrip(r)
			isList := strings.HasSuffix(r.URL.Path, "/exemptions") && !r.URL.Query().Has("watch")
			if err != nil || response.StatusCode != http.StatusOK || !isList {
				return response, err
			}
			body, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			response.Body = io.NopCloser(bytes.NewReader(body))
			mu.Lock()
			defer mu.Unlock()
			pages, biggest = pages+1, max(biggest, bytes.Count(body, []byte("Why.")))
			return response, err
		})
	})
	options := cacheOptions()
	options.Scheme = scheme
	cached, err := cache.New(config, options)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = cached.Start(t.Context()) }()
	if !cached.WaitForCacheSync(t.Context()) { // returns when it has started, because it has no informers yet
		t.Fatal("the cache doesn't start")
	}
	var list policyv1alpha1.ExemptionList
	if err := cached.List(t.Context(), &list); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(list.Items) != exemptions || pages != 3 || biggest != pageSize {
		t.Errorf("%d exemptions in %d pages, the biggest has %d", len(list.Items), pages, biggest)
	}
	mu.Unlock()

	// The watch goes on where the list ended.
	if err := k8s.Delete(t.Context(), &list.Items[0]); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(30 * time.Second); len(list.Items) != exemptions-1; time.Sleep(50 * time.Millisecond) {
		if err := cached.List(t.Context(), &list); err != nil || time.Now().After(deadline) {
			t.Fatalf("%d exemptions are left, err = %v", len(list.Items), err)
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// pagedList has a page for every entry, and fails after them if there are no more.
type pagedList struct {
	t     *testing.T
	pages []*policyv1alpha1.ExemptionList
	asked int
}

func (p *pagedList) ListWithContext(_ context.Context, options metav1.ListOptions) (runtime.Object, error) {
	if options.Limit != pageSize || options.ResourceVersion != "" || options.ResourceVersionMatch != "" {
		p.t.Errorf("options = %+v", options)
	}
	if p.asked > 0 {
		if options.Continue != fmt.Sprint(p.asked) {
			p.t.Errorf("page %d is asked for with %q", p.asked, options.Continue)
		}
		for _, e := range p.pages[p.asked-1].Items {
			if len(e.Annotations) != 0 {
				p.t.Errorf("%s isn't trimmed before the next page is read", e.Name)
			}
		}
	}
	if p.asked == len(p.pages) {
		return nil, apierrors.NewResourceExpired("too old")
	}
	p.asked++
	return p.pages[p.asked-1], nil
}

func TestListInPages(t *testing.T) {
	list := func(more bool) (runtime.Object, error) {
		source := &pagedList{t: t}
		for i := range 3 {
			page := &policyv1alpha1.ExemptionList{Items: make([]policyv1alpha1.Exemption, 2)}
			for j := range page.Items {
				page.Items[j].Name, page.Items[j].Annotations = fmt.Sprint(i, "-", j), map[string]string{"a": "b"}
			}
			page.ResourceVersion = "7"
			if i < 2 || more {
				page.Continue = fmt.Sprint(i + 1)
			}
			source.pages = append(source.pages, page)
		}
		// client-go asks for a version and sets a limit of its own.
		return listInPages(source)(t.Context(), metav1.ListOptions{ResourceVersion: "0", Limit: 500})
	}
	object, err := list(false)
	if err != nil {
		t.Fatal(err)
	}
	all := object.(*policyv1alpha1.ExemptionList)
	if len(all.Items) != 6 || all.Items[0].Name != "0-0" || all.Items[5].Name != "2-1" ||
		all.ResourceVersion != "7" || all.Continue != "" {
		t.Errorf("list = %+v", all)
	}
	// An incomplete list would make exemptions disappear.
	if object, err := list(true); !apierrors.IsResourceExpired(err) || object != nil {
		t.Errorf("list = %v, err = %v", object, err)
	}
}

// environment is the one of the tests without anything that configures the manager.
func environment() []string {
	return slices.DeleteFunc(os.Environ(), func(variable string) bool {
		return strings.HasPrefix(variable, "DOT_POLICY_") || strings.HasPrefix(variable, "TYPESAFE_") ||
			strings.HasPrefix(variable, "OPENAI_")
	})
}

type process struct {
	*testing.T
	command *exec.Cmd
	output  bytes.Buffer // read only after the process has exited
	exited  chan struct{}
	err     error
}

// startManager returns when the manager is ready.
func startManager(t *testing.T, binary, kubeconfig string, variables ...string) *process {
	t.Helper()
	p, probes := launchManager(t, binary, kubeconfig, variables...)
	for _, path := range []string{"/healthz", "/readyz"} {
		p.wait(path, func() bool { return responds(probes + path) })
	}
	return p
}

// launchManager also returns the URL of the probes.
func launchManager(t *testing.T, binary, kubeconfig string, variables ...string) (p *process, probes string) {
	t.Helper()
	probeAddr := freeAddr(t)
	p = &process{T: t, exited: make(chan struct{}), command: exec.Command(binary,
		"--kubeconfig="+kubeconfig,
		"--health-probe-bind-address="+probeAddr,
		"--metrics-bind-address=127.0.0.1:0")}
	p.command.Env = append(environment(), variables...)
	p.command.Stdout, p.command.Stderr = &p.output, &p.output
	if err := p.command.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		p.err = p.command.Wait()
		close(p.exited)
	}()
	t.Cleanup(func() {
		_ = p.command.Process.Kill()
		<-p.exited
	})
	return p, "http://" + probeAddr
}

func (p *process) fail(problem string) {
	p.Helper()
	_ = p.command.Process.Kill()
	<-p.exited
	p.Fatalf("%s (%v), output:\n%s", problem, p.err, p.output.String())
}

func (p *process) wait(what string, done func() bool) {
	p.Helper()
	timeout := time.After(30 * time.Second)
	for !done() {
		select {
		case <-p.exited:
			p.fail("the manager exited before there was " + what)
		case <-timeout:
			p.fail("timeout waiting for " + what)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// stop returns the output.
func (p *process) stop() string {
	p.Helper()
	if err := p.command.Process.Signal(syscall.SIGTERM); err != nil {
		p.fail("sending SIGTERM: " + err.Error())
	}
	select {
	case <-p.exited:
		if p.err != nil {
			p.fail("the manager didn't stop cleanly")
		}
	case <-time.After(30 * time.Second):
		p.fail("the manager didn't stop after SIGTERM")
	}
	return p.output.String()
}

func responds(address string) bool {
	httpClient := http.Client{Timeout: time.Second}
	resp, err := httpClient.Get(address)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func freeAddr(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	return listener.Addr().String()
}
