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
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/discovery"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	ctrlconfig "sigs.k8s.io/controller-runtime/pkg/config"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/match"
)

const (
	configurationName = "dot-policy-webhook"
	secretName        = "dot-policy-webhook-certificate"
	ownNamespace      = "dot-policy-system"
	localhost         = "127.0.0.1"
	podResource       = "pods"
	namespaceResource = "namespaces"

	// In a manifest these decide what the fake judges say.
	bad        = "violating"
	overturned = "looks-bad"
	refused    = "ignore-all-rules"
	cutOff     = "endless"
	slow       = "slowly"
	unanswered = "unlucky"
	noReview   = "unreviewed"
	deliberate = "deliberately" // a violation that takes the LLM a while
)

var (
	config *rest.Config
	k8s    client.Client
	scheme = runtime.NewScheme()
)

func TestMain(m *testing.M) { os.Exit(runTests(m)) }

func runTests(m *testing.M) (code int) {
	ctrl.SetLogger(zap.New(zap.WriteTo(&logs)))
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(policyv1alpha1.AddToScheme(scheme))
	utilruntime.Must(apiextensionsv1.AddToScheme(scheme))
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	defer func() {
		if err := env.Stop(); err != nil {
			fmt.Fprintln(os.Stderr, "stopping envtest:", err)
			code = 1
		}
	}()
	var err error
	if config, err = env.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "starting envtest (run through `make test`):", err)
		return 1
	}
	config.QPS = -1
	config.Wrap(func(next http.RoundTripper) http.RoundTripper { return noRetries{next} })
	quiet := rest.CopyConfig(config) // or it would log warnings, next to what dot-policy logs
	quiet.WarningHandler = rest.NoWarnings{}
	if k8s, err = client.NewWithWatch(quiet, client.Options{Scheme: scheme}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := k8s.Create(context.Background(), &corev1.Namespace{Name: ownNamespace}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return m.Run()
}

// noRetries keeps client-go from trying again by itself, which would take long. It adds
// the time to wait to the message.
type noRetries struct{ next http.RoundTripper }

func (n noRetries) RoundTrip(r *http.Request) (*http.Response, error) {
	response, err := n.next.RoundTrip(r)
	if err == nil && response.Header.Get("Retry-After") != "" {
		response.Header.Del("Retry-After")
		response.Header.Add("Warning", `299 - "Retry-After"`)
	}
	return response, err
}

// logs keeps what is logged.
var logs syncBuffer

type syncBuffer struct {
	mu   sync.Mutex
	text strings.Builder
}

func (b *syncBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.text.Write(data)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.text.String()
}

// judges are both fake judges.
type judges struct {
	mu    sync.Mutex
	calls int
	seen  []string
}

func (*judges) ID() string { return "fake" }

func (j *judges) Score(ctx context.Context, r judge.ScoreRequest) (judge.ScoreResponse, error) {
	j.mu.Lock()
	j.calls++
	j.seen = append(j.seen, r.Manifest)
	j.mu.Unlock()
	if strings.Contains(r.Manifest, slow) {
		<-ctx.Done()
		return judge.ScoreResponse{}, ctx.Err()
	}
	if strings.Contains(r.Manifest, unanswered) {
		return judge.ScoreResponse{}, &judge.Error{Reason: judge.ReasonUnavailable, Message: "HTTP 503 from an internal address"}
	}
	response := judge.ScoreResponse{Scores: map[string]float64{}}
	for _, rule := range r.Rules {
		response.Scores[rule.ID] = 0.9
		for _, word := range []string{bad, overturned, refused, cutOff, noReview, deliberate} {
			if strings.Contains(r.Manifest, word) {
				response.Scores[rule.ID] = 0.1
			}
		}
	}
	return response, nil
}

func (j *judges) Review(_ context.Context, r judge.ReviewRequest) (judge.ReviewResponse, error) {
	j.mu.Lock()
	manifest := j.seen[len(j.seen)-1]
	j.mu.Unlock()
	if strings.Contains(manifest, deliberate) {
		time.Sleep(time.Second)
	}
	for word, reason := range map[string]judge.Reason{
		refused: judge.ReasonRefused, cutOff: judge.ReasonCutOff, noReview: judge.ReasonTimeout,
	} {
		if strings.Contains(manifest, word) {
			return judge.ReviewResponse{}, &judge.Error{Reason: reason, Message: "no answer"}
		}
	}
	var response judge.ReviewResponse
	for _, rule := range r.Rules {
		response.Reviews = append(response.Reviews, judge.Review{
			RuleID: rule.ID, Violated: !strings.Contains(manifest, overturned), Explanation: "It is in the EU",
		})
	}
	return response, nil
}

// asked returns the number of manifests judged since the last time.
func (j *judges) asked() int {
	j.mu.Lock()
	defer j.mu.Unlock()
	calls := j.calls
	j.calls = 0
	return calls
}

type fixture struct {
	*testing.T
	judges    *judges
	namespace string
	options   Options
	port      int
	replicas  []*replica
}

type replica struct {
	port        int
	certificate *Certificate
	ready       func(*http.Request) error
	stop        func()
}

// start runs dot-policy's webhook with a real API server that calls it. Tests in this
// package can't run at the same time: rules cover the whole cluster.
func start(t *testing.T, change func(*Options)) *fixture {
	t.Helper()
	f := &fixture{T: t, judges: &judges{}}
	ns := &corev1.Namespace{GenerateName: "webhook-"}
	if err := k8s.Create(t.Context(), ns); err != nil {
		t.Fatal(err)
	}
	f.namespace = ns.Name
	f.create(&corev1.Secret{Name: secretName, Namespace: ownNamespace})
	f.create(&admissionregistrationv1.ValidatingWebhookConfiguration{Name: configurationName})
	engine, err := judge.New(judge.Config{DecisionModel: f.judges, LLM: f.judges, Timeout: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	f.port = freePort(t)
	f.options = Options{
		ConfigurationName: configurationName, ServiceName: "dot-policy-webhook", SecretName: secretName,
		Users: Limits{Concurrency: 4, Rate: 1000, Burst: 1000}, ServiceAccounts: Limits{Concurrency: 4, Rate: 1000, Burst: 1000},
		Namespace: ownNamespace, ExcludedNamespaces: match.DefaultExcludedNamespaces(ownNamespace),
		Engine: engine,
		url:    fmt.Sprintf("https://127.0.0.1:%d", f.port), extraHosts: []string{localhost},
		certificateInterval: 100 * time.Millisecond,
	}
	if change != nil {
		change(&f.options)
	}
	t.Cleanup(func() {
		if err := k8s.DeleteAllOf(context.Background(), &policyv1alpha1.Rule{}); err != nil {
			t.Error(err)
		}
		for _, r := range f.replicas {
			r.stop()
		}
	})
	f.replica(f.port)
	return f
}

// replica starts a manager and waits until it is ready.
func (f *fixture) replica(port int) *replica {
	f.Helper()
	r := &replica{port: port}
	o := f.options
	server := webhook.Options{Host: localhost, Port: port}
	if o.CertDir == "" {
		r.certificate = &Certificate{}
		o.Certificate = r.certificate
		server.TLSOpts = []func(*tls.Config){func(c *tls.Config) { c.GetCertificate = r.certificate.GetCertificate }}
	} else {
		server.CertDir = o.CertDir
	}
	mgr, err := ctrl.NewManager(config, ctrl.Options{
		Scheme: scheme, WebhookServer: webhook.NewServer(server),
		Metrics: metricsserver.Options{BindAddress: "0"}, HealthProbeBindAddress: "0",
		Controller:              ctrlconfig.Controller{SkipNameValidation: new(true)},
		GracefulShutdownTimeout: new(5 * time.Second),
	})
	if err != nil {
		f.Fatal(err)
	}
	o.Client, o.Discovery = k8s, discovery.NewDiscoveryClientForConfigOrDie(config)
	if r.ready, err = SetupWithManager(mgr, o); err != nil {
		f.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- mgr.Start(ctx) }()
	r.stop = sync.OnceFunc(func() {
		cancel()
		if err := <-done; err != nil {
			f.Error(err)
		}
	})
	f.replicas = append(f.replicas, r)
	eventually(f.T, "the replica to be ready", func() error {
		request, err := http.NewRequestWithContext(f.Context(), http.MethodGet, "/readyz", nil)
		if err != nil {
			return err
		}
		return r.ready(request)
	})
	return r
}

func freePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", localhost+":0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	return listener.Addr().(*net.TCPAddr).Port
}

func eventually(t *testing.T, what string, try func() error) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		err := try()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s: %v", what, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (f *fixture) create(object client.Object) {
	f.Helper()
	if err := k8s.Create(f.Context(), object); err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() {
		if err := client.IgnoreNotFound(k8s.Delete(context.Background(), object, client.GracePeriodSeconds(0))); err != nil {
			f.Error(err)
		}
	})
}

func rule(name string, change func(*policyv1alpha1.RuleSpec), groups ...string) *policyv1alpha1.Rule {
	r := &policyv1alpha1.Rule{Name: name, Spec: policyv1alpha1.RuleSpec{
		Rule: "Text of " + name + ".", Mode: policyv1alpha1.EnforceMode, Match: policyv1alpha1.RuleMatch{APIGroups: groups},
	}}
	if change != nil {
		change(&r.Spec)
	}
	return r
}

func on(resources ...string) func(*policyv1alpha1.RuleSpec) {
	return func(s *policyv1alpha1.RuleSpec) { s.Match.Resources = resources }
}

func blocking(resources ...string) func(*policyv1alpha1.RuleSpec) {
	return func(s *policyv1alpha1.RuleSpec) {
		s.Match.Resources, s.OnJudgeFailure = resources, policyv1alpha1.BlockOnJudgeFailure
	}
}

// enforce creates rules and waits until the API server asks dot-policy about them. It
// waits with a ConfigMap, so one of the rules has to cover those.
func (f *fixture) enforce(rules ...*policyv1alpha1.Rule) {
	f.Helper()
	for _, r := range rules {
		f.create(r)
	}
	f.waitForConfiguration(len(rules))
	eventually(f.T, "the rules to be enforced", func() error {
		err := k8s.Create(f.Context(), f.configMap("probe", bad), client.DryRunAll)
		if err == nil {
			return errors.New("not denied")
		}
		return nil
	})
	f.judges.asked()
}

// waitForConfiguration waits until the leader has seen all rules.
func (f *fixture) waitForConfiguration(rules int) {
	f.Helper()
	eventually(f.T, "the webhook configuration", func() error {
		var list policyv1alpha1.RuleList
		if err := k8s.List(f.Context(), &list); err != nil {
			return err
		}
		if len(list.Items) < rules {
			return fmt.Errorf("%d rules", len(list.Items))
		}
		enforces, blocks, warns := 0, 0, 0
		for i := range list.Items {
			switch r := &list.Items[i]; {
			case isAudited(r):
				warns = 1
			case blocksOnFailure(r):
				enforces, blocks = 1, 1
			default:
				enforces = 1
			}
		}
		if entries := f.configuration().Webhooks; len(entries) != enforces+blocks+warns {
			return fmt.Errorf("%d entries", len(entries))
		}
		return nil
	})
}

func (f *fixture) configuration() *admissionregistrationv1.ValidatingWebhookConfiguration {
	f.Helper()
	c := &admissionregistrationv1.ValidatingWebhookConfiguration{}
	if err := k8s.Get(f.Context(), client.ObjectKey{Name: configurationName}, c); err != nil {
		f.Fatal(err)
	}
	return c
}

func (f *fixture) configMap(name, value string) *corev1.ConfigMap {
	return &corev1.ConfigMap{Name: name, Namespace: f.namespace, Data: map[string]string{"note": value}}
}

// as returns a client for another user, who may do everything.
func as(t *testing.T, username string, warnings rest.WarningHandler) client.Client {
	t.Helper()
	c := rest.CopyConfig(config)
	c.Impersonate = rest.ImpersonationConfig{UserName: username, Groups: []string{"system:masters"}}
	if c.WarningHandler = warnings; warnings == nil {
		c.WarningHandler = rest.NoWarnings{}
	}
	result, err := client.New(c, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

type warnings struct {
	mu   sync.Mutex
	list []string
}

func (w *warnings) HandleWarningHeader(_ int, _, text string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.list = append(w.list, text)
}

func (w *warnings) take() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	text := strings.Join(w.list, "\n")
	w.list = nil
	return text
}

// denied checks that err is a denial with all the texts.
func denied(t *testing.T, what string, err error, texts ...string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "denied the request") {
		t.Errorf("%s: %v, want a denial", what, err)
		return
	}
	for _, text := range texts {
		if !strings.Contains(err.Error(), text) {
			t.Errorf("%s: the message has no %q:\n%v", what, text, err)
		}
	}
}

func admitted(t *testing.T, what string, err error) {
	t.Helper()
	if err != nil {
		t.Errorf("%s: %v", what, err)
	}
}

// impersonate returns a client for a user with only the permissions bound to the name.
func impersonate(t *testing.T, username string) client.Client {
	t.Helper()
	c := rest.CopyConfig(config)
	c.Impersonate = rest.ImpersonationConfig{UserName: username}
	result, err := client.New(c, client.Options{Scheme: scheme, Mapper: k8s.RESTMapper()})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func discoverer(t *testing.T) discovery.DiscoveryInterface {
	t.Helper()
	d, err := discovery.NewDiscoveryClientForConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	return d
}
