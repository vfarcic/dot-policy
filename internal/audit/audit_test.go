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
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	storagev1 "k8s.io/api/storage/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/discovery"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/crd"
	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/match"
	"github.com/vfarcic/dot-policy/internal/served"
)

var (
	env    *envtest.Environment
	config *rest.Config
	k8s    client.Client
	scheme = runtime.NewScheme()

	reportCRDs = envtest.CRDInstallOptions{
		Paths: []string{filepath.Join("testdata", "reports")}, ErrorIfPathMissing: true,
	}
)

func TestMain(m *testing.M) { os.Exit(runTests(m)) }

func runTests(m *testing.M) (code int) {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(policyv1alpha1.AddToScheme(scheme))
	utilruntime.Must(apiextensionsv1.AddToScheme(scheme))
	env = &envtest.Environment{
		CRDDirectoryPaths: []string{
			filepath.Join("..", "..", "config", "crd", "bases"),
			filepath.Join("testdata", "reports"), filepath.Join("testdata", "widgets"),
		},
		ErrorIfCRDPathMissing: true,
	}
	// With the cache, every list after a write waits up to 0.1 s for the cache to be current.
	env.ControlPlane.GetAPIServer().Configure().Set("watch-cache", "false")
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
	if k8s, err = client.New(config, client.Options{Scheme: scheme}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return m.Run()
}

const configMapResource = "configmaps"

// bad in a manifest makes it violate every rule.
const bad = "violating"

// harmless is a name or an image that doesn't.
const harmless = "good"

const replicaSetKind = "ReplicaSet"

// noteKey is the entry of the ConfigMaps that decides.
const noteKey = "note"

// judges are both fake judges.
type judges struct {
	mu          sync.Mutex
	calls       int // of the decision model
	reviews     int
	err         error // of the decision model
	llmErr      error
	explanation string
	onScore     func()
	poison      string // in a manifest makes the LLM fail
}

func (j *judges) ID() string { return "fake" }

func (j *judges) Score(_ context.Context, r judge.ScoreRequest) (judge.ScoreResponse, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.calls++
	if j.onScore != nil {
		j.onScore()
	}
	response := judge.ScoreResponse{Scores: map[string]float64{}}
	for _, rule := range r.Rules {
		response.Scores[rule.ID] = 0.9
		if strings.Contains(r.Manifest, bad) {
			response.Scores[rule.ID] = 0.1
		}
	}
	return response, j.err
}

func (j *judges) Review(_ context.Context, r judge.ReviewRequest) (judge.ReviewResponse, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.reviews++
	var response judge.ReviewResponse
	for _, rule := range r.Rules {
		response.Reviews = append(response.Reviews, judge.Review{RuleID: rule.ID, Violated: true, Explanation: j.explanation})
	}
	if j.poison != "" && strings.Contains(r.Manifest, j.poison) {
		return response, &judge.Error{Reason: judge.ReasonTimeout, Message: "no answer in time"}
	}
	return response, j.llmErr
}

// asked returns the calls since the last time.
func (j *judges) asked() int {
	j.mu.Lock()
	defer j.mu.Unlock()
	calls := j.calls
	j.calls = 0
	return calls
}

func (j *judges) fail(err, llmErr error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.err, j.llmErr = err, llmErr
}

type fixture struct {
	*testing.T
	judges    *judges
	namespace string
	config    Config
	auditor   *Auditor
	offset    time.Duration // of the clock
	state     *State
	// withoutLLM counts from the next restart.
	withoutLLM bool
}

// newFixture returns an auditor and a namespace. Everything the test creates through
// it is deleted afterwards, because an audit covers the whole cluster.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{T: t, judges: &judges{explanation: "It is in the EU."}, config: Config{
		Interval: time.Hour, MaxJudgments: 1000, MaxPerDay: 100_000, Rate: 10_000, Concurrency: 4,
		ExcludedNamespaces: match.DefaultExcludedNamespaces(""),
	}, state: NewState(nil, client.ObjectKey{})}
	ns := &corev1.Namespace{GenerateName: "audit-"}
	if err := k8s.Create(t.Context(), ns); err != nil {
		t.Fatal(err)
	}
	f.namespace = ns.Name
	t.Cleanup(func() {
		ctx := context.Background()
		if err := k8s.DeleteAllOf(ctx, &policyv1alpha1.Rule{}); err != nil {
			t.Error(err)
		}
		for _, kind := range []string{namespacedReport, clusterReport} {
			for _, report := range listReports(t, kind) {
				if err := client.IgnoreNotFound(k8s.Delete(ctx, &report)); err != nil {
					t.Error(err)
				}
			}
		}
	})
	f.restart(k8s, config)
	return f
}

// restart replaces the auditor and its engine, which forget everything but the state,
// which is in a Secret in a cluster.
func (f *fixture) restart(c client.Client, config *rest.Config) {
	f.Helper()
	engine, err := judge.New(judge.Config{
		DecisionModel: f.judges, LLM: f.judges, WithoutLLM: f.withoutLLM, Schemas: crd.NewCluster(c, c.RESTMapper()),
	})
	if err != nil {
		f.Fatal(err)
	}
	f.auditor, err = New(Options{
		Config: f.config, Client: c, API: config, Rules: k8s, Discovery: discovery.NewDiscoveryClientForConfigOrDie(config),
		State: f.state, Engine: engine,
	})
	if err != nil {
		f.Fatal(err)
	}
	f.auditor.now = func() time.Time { return time.Now().Add(f.offset) }
}

func (f *fixture) run() time.Duration {
	f.Helper()
	next, err := f.auditor.Run(f.Context())
	if err != nil {
		f.Fatal(err)
	}
	return next
}

// runAsking runs an audit and checks how many manifests were judged.
func (f *fixture) runAsking(want int, when string) {
	f.Helper()
	f.judges.asked()
	f.run()
	if got := f.judges.asked(); got != want {
		f.Errorf("%s: %d manifests were judged, want %d", when, got, want)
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

func (f *fixture) rule(name string, resources ...string) *policyv1alpha1.Rule {
	f.Helper()
	rule := &policyv1alpha1.Rule{Name: name, Spec: policyv1alpha1.RuleSpec{
		Rule: "Text of " + name + ".", Match: policyv1alpha1.RuleMatch{APIGroups: []string{"*"}, Resources: resources},
	}}
	if err := k8s.Create(f.Context(), rule); err != nil {
		f.Fatal(err)
	}
	return rule
}

func (f *fixture) configMap(name, value string) *corev1.ConfigMap {
	f.Helper()
	cm := &corev1.ConfigMap{
		Name: name, Namespace: f.namespace, Data: map[string]string{noteKey: value},
	}
	f.create(cm)
	return cm
}

func (f *fixture) status(name string) policyv1alpha1.RuleStatus {
	f.Helper()
	var rule policyv1alpha1.Rule
	if err := k8s.Get(f.Context(), client.ObjectKey{Name: name}, &rule); err != nil {
		f.Fatal(err)
	}
	return rule.Status
}

// expect checks the numbers and the condition in a rule's status.
func (f *fixture) expect(name string, covered, violations, notJudged, pending int32, reason string) policyv1alpha1.RuleStatus {
	f.Helper()
	status := f.status(name)
	condition := meta.FindStatusCondition(status.Conditions, policyv1alpha1.ConditionAudited)
	if condition == nil || status.Covered == nil || status.LastAuditTime == nil {
		f.Fatalf("status = %+v", status)
	}
	got := []int32{*status.Covered, *status.Violations, *status.NotJudged, *status.Pending}
	if want := []int32{covered, violations, notJudged, pending}; !slices.Equal(got, want) || condition.Reason != reason ||
		(condition.Status == metav1.ConditionTrue) != (reason == policyv1alpha1.ReasonComplete) {
		f.Errorf("covered, violations, notJudged, pending = %v, want %v; condition %s: %s, want %s",
			got, want, condition.Reason, condition.Message, reason)
	}
	return status
}

func listReports(t *testing.T, kind string) []unstructured.Unstructured {
	t.Helper()
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(reportVersion.WithKind(kind + "List"))
	if err := k8s.List(context.Background(), list); err != nil {
		t.Fatal(err)
	}
	return list.Items
}

// results returns the results in the reports of a namespace by resource and rule.
func (f *fixture) results(namespace string) map[string]reportResult {
	f.Helper()
	results := map[string]reportResult{}
	for _, item := range listReports(f.T, reportKind(namespace)) {
		if item.GetNamespace() != namespace {
			continue
		}
		var report policyReport
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(item.Object, &report); err != nil {
			f.Fatal(err)
		}
		for _, result := range report.Results {
			key := result.Resources[0].Name + " " + result.Policy
			if _, ok := results[key]; ok {
				f.Errorf("%s is reported twice", key)
			}
			results[key] = result
		}
	}
	return results
}

func TestLifecycle(t *testing.T) {
	f := newFixture(t)
	rule := f.rule("eu", "configmaps", "storageclasses")
	good, violating := f.configMap(harmless, "fine"), f.configMap("bad", bad)
	violating.Data["password"] = "hunter2"
	if err := k8s.Update(t.Context(), violating); err != nil {
		t.Fatal(err)
	}
	f.create(&storagev1.StorageClass{Name: "class", Provisioner: "example.com/" + bad})
	f.runAsking(3, "first audit")
	f.expect("eu", 3, 2, 0, 0, policyv1alpha1.ReasonComplete)

	results := f.results(f.namespace)
	result := results["bad eu"]
	if len(results) != 1 || result.Result != resultFail || result.Severity != "medium" ||
		result.Message != modelPrefix+"It is in the EU." || result.Properties[propertyWrittenBy] != writtenByModel ||
		result.Resources[0].UID != string(violating.UID) || result.Properties[propertyRedacted] != "data.password" {
		t.Errorf("results = %+v", results)
	}
	if strings.Contains(fmt.Sprint(results), "hunter2") {
		t.Error("the report has the redacted value")
	}
	if results := f.results(""); len(results) != 1 || results["class eu"].Result != resultFail {
		t.Errorf("cluster results = %+v", results)
	}

	f.restart(k8s, config)
	f.runAsking(0, "after a restart")
	f.expect("eu", 3, 2, 0, 0, policyv1alpha1.ReasonComplete)

	// The API server records who applied it, and nothing else.
	owned := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1", "kind": configMapKind.GVK.Kind, "metadata": map[string]any{"name": harmless, "namespace": f.namespace},
		"data": map[string]any{noteKey: "fine"},
	}}
	if err := k8s.Apply(t.Context(), client.ApplyConfigurationFromUnstructured(owned), client.FieldOwner("other"),
		client.ForceOwnership); err != nil {
		t.Fatal(err)
	}
	before := good.ResourceVersion
	if err := k8s.Get(t.Context(), client.ObjectKeyFromObject(good), good); err != nil || good.ResourceVersion == before {
		t.Fatalf("the object wasn't written: %v", err)
	}
	f.runAsking(0, "after a change that Kubernetes maintains")

	if err := k8s.Get(t.Context(), client.ObjectKeyFromObject(rule), rule); err != nil { // its status changed
		t.Fatal(err)
	}
	rule.Spec.Severity = policyv1alpha1.SeverityHigh
	if err := k8s.Update(t.Context(), rule); err != nil {
		t.Fatal(err)
	}
	f.runAsking(0, "after a new severity")
	if got := f.results(f.namespace)["bad eu"].Severity; got != "high" {
		t.Errorf("severity = %s", got)
	}

	good.Data[noteKey] = "now " + bad
	if err := k8s.Update(t.Context(), good); err != nil {
		t.Fatal(err)
	}
	if err := k8s.Delete(t.Context(), violating); err != nil {
		t.Fatal(err)
	}
	f.configMap("new", "fine")
	f.runAsking(2, "after a change, a deletion and a new object")
	if results := f.results(f.namespace); len(results) != 1 || results["good eu"].Result != resultFail {
		t.Errorf("results = %+v", results)
	}

	f.rule("second", "configmaps")
	f.runAsking(2, "after a new rule")
	f.expect("second", 2, 1, 0, 0, policyv1alpha1.ReasonComplete)

	if err := k8s.Delete(t.Context(), rule); err != nil {
		t.Fatal(err)
	}
	f.run()
	if results := f.results(f.namespace); len(results) != 1 || results["good second"].Result != resultFail {
		t.Errorf("results = %+v", results)
	}
	if reports := listReports(t, clusterReport); len(reports) != 0 {
		t.Errorf("%d cluster reports are left", len(reports))
	}
	if err := k8s.DeleteAllOf(t.Context(), &policyv1alpha1.Rule{}); err != nil {
		t.Fatal(err)
	}
	f.run()
	if reports := listReports(t, namespacedReport); len(reports) != 0 {
		t.Errorf("%d reports are left without rules", len(reports))
	}
}

// TestWithoutLLM: turning the option on or off judges everything again, and reports say who
// decided.
func TestWithoutLLM(t *testing.T) {
	f := newFixture(t)
	f.rule("eu", "configmaps")
	f.configMap(harmless, "fine")
	f.configMap("bad", bad)
	f.runAsking(2, "with the LLM")
	for _, without := range []bool{true, false} {
		f.withoutLLM = without
		f.restart(k8s, config)
		f.runAsking(2, fmt.Sprintf("without the LLM: %v", without))
		f.expect("eu", 2, 1, 0, 0, policyv1alpha1.ReasonComplete)
		result := f.results(f.namespace)["bad eu"]
		_, byModel := result.Properties[propertyWrittenBy]
		if result.Result != resultFail || byModel == without || strings.HasPrefix(result.Message, modelPrefix) == without ||
			strings.HasPrefix(result.Message, judge.DecidedAlone+" The rule: ") != without {
			t.Errorf("without the LLM: %v: %+v", without, result)
		}
		f.restart(k8s, config)
		f.runAsking(0, "after a restart")
	}
}

func TestNamespaces(t *testing.T) {
	f := newFixture(t)
	rule := f.rule("r", "configmaps")
	f.configMap("bad", bad)
	rule.Spec.Match.Namespaces.Exclude = []string{f.namespace}
	if err := k8s.Update(t.Context(), rule); err != nil {
		t.Fatal(err)
	}
	f.runAsking(0, "excluded by the rule")
	f.expect("r", 0, 0, 0, 0, policyv1alpha1.ReasonComplete)
}

func TestFailingJudge(t *testing.T) {
	for name, down := range map[string]func(*judges, error){
		"decision model": func(j *judges, err error) { j.fail(err, nil) },
		"LLM":            func(j *judges, err error) { j.fail(nil, err) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.rule("r", "configmaps")
			const objects = 30
			for i := range objects {
				f.configMap(fmt.Sprintf("cm-%02d", i), bad)
			}
			down(f.judges, &judge.Error{Reason: judge.ReasonUnavailable, Message: "it is down"})
			next := f.run()
			calls := f.judges.asked()
			// Those in progress when the limit is reached still end.
			if calls < maxFailures || calls > maxFailures+f.config.Concurrency {
				t.Errorf("%d calls to a judge that is down", calls)
			}
			f.expect("r", objects, 0, int32(calls), int32(objects-calls), policyv1alpha1.ReasonJudgeFailing)
			if next <= 0 || next > minBackoff {
				t.Errorf("next audit after %s", next)
			}
			for _, result := range f.results(f.namespace) {
				if result.Result != resultError || !strings.Contains(result.Message, "it is down") ||
					result.Properties[propertyWrittenBy] != "" {
					t.Errorf("result = %+v", result)
				}
			}
			f.runAsking(0, "during the pause")
			f.offset += next + time.Second
			f.judges.asked()
			if again := f.run(); again <= minBackoff {
				t.Errorf("the pause doesn't grow: %s", again)
			}
			if calls := f.judges.asked(); calls < 1 || calls > maxFailures+f.config.Concurrency {
				t.Errorf("%d calls after the pause", calls)
			}
			down(f.judges, nil)
			f.offset += f.config.Interval
			f.run()
			f.expect("r", objects, objects, 0, 0, policyv1alpha1.ReasonComplete)
		})
	}
}

// TestRefusal checks a failure that only the manifest may have caused: the others
// are judged, and it is retried less and less often.
func TestRefusal(t *testing.T) {
	f := newFixture(t)
	f.rule("r", "configmaps")
	f.configMap("bad", bad)
	f.configMap(harmless, "fine")
	f.judges.fail(nil, &judge.Error{Reason: judge.ReasonRefused, Message: "no"})
	f.runAsking(2, "first audit")
	f.expect("r", 2, 0, 1, 0, policyv1alpha1.ReasonNotJudged)
	f.runAsking(0, "at once")
	f.offset += minBackoff + time.Second
	f.runAsking(1, "after the first delay")
	f.restart(k8s, config)
	f.runAsking(0, "after a restart")
	f.offset += minBackoff + time.Second
	f.runAsking(0, "after the first delay again")
	f.offset += minBackoff
	f.runAsking(1, "after the second delay")
}

func TestLimit(t *testing.T) {
	f := newFixture(t)
	f.config.MaxJudgments = 2
	f.restart(k8s, config)
	f.rule("r", "configmaps")
	cm := f.configMap("a", bad)
	for _, name := range []string{"b", "c", "d", "e"} {
		f.configMap(name, bad)
	}
	f.runAsking(2, "first audit")
	status := f.expect("r", 5, 2, 0, 3, policyv1alpha1.ReasonLimitReached)
	if message := status.Conditions[0].Message; !strings.Contains(message, "limit of 2") {
		t.Errorf("message = %s", message)
	}
	f.runAsking(2, "second audit")
	f.runAsking(1, "third audit")
	f.expect("r", 5, 5, 0, 0, policyv1alpha1.ReasonComplete)

	// A violation doesn't disappear because there was no time to judge it again.
	f.config.MaxJudgments = 1
	f.restart(k8s, config)
	if err := k8s.Get(t.Context(), client.ObjectKeyFromObject(cm), cm); err != nil {
		t.Fatal(err)
	}
	f.rule("s", "configmaps") // every object has to be judged again
	f.runAsking(1, "after a new rule")
	f.expect("r", 5, 5, 0, 4, policyv1alpha1.ReasonLimitReached)
	f.expect("s", 5, 1, 0, 4, policyv1alpha1.ReasonLimitReached)
	outdated := 0
	for _, result := range f.results(f.namespace) {
		if result.Properties[propertyOutdated] == propertyTrue {
			outdated++
		}
	}
	if outdated != 4 {
		t.Errorf("%d results are outdated", outdated)
	}
}

// TestRulesChangeDuringAudit checks that an audit with old rules ends, but keeps what
// it paid for.
func TestRulesChangeDuringAudit(t *testing.T) {
	f := newFixture(t)
	f.config.Concurrency = 1
	f.restart(k8s, config)
	f.rule("r", "configmaps")
	f.configMap("a", bad)
	f.configMap("b", bad)
	f.judges.onScore = sync.OnceFunc(func() { f.rule("later", "storageclasses") })
	f.runAsking(1, "interrupted audit")
	if status := f.status("r"); status.LastAuditTime != nil {
		t.Errorf("status = %+v", status)
	}
	f.runAsking(1, "next audit")
	f.expect("r", 2, 2, 0, 0, policyv1alpha1.ReasonComplete)
}

func TestNoJudges(t *testing.T) {
	f := newFixture(t)
	f.rule("r", "configmaps")
	f.auditor.engine, f.auditor.noEngine = nil, "TYPESAFE_API_KEY is not set"
	f.run()
	condition := f.status("r").Conditions[0]
	if condition.Reason != policyv1alpha1.ReasonJudgesNotConfigured || condition.Status != metav1.ConditionFalse ||
		!strings.Contains(condition.Message, "TYPESAFE_API_KEY") {
		t.Errorf("condition = %+v", condition)
	}
}

func TestMissingReportCRDs(t *testing.T) {
	f := newFixture(t)
	f.rule("r", "configmaps")
	f.configMap("a", bad)
	if err := envtest.UninstallCRDs(config, reportCRDs); err != nil {
		t.Fatal(err)
	}
	reinstall := sync.OnceFunc(func() {
		if _, err := envtest.InstallCRDs(config, reportCRDs); err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(reinstall)
	waitForReports := func(want bool) {
		t.Helper()
		for range 100 {
			kinds, err := served.Discover(f.auditor.discovery)
			if err != nil {
				t.Fatal(err)
			}
			if _, problem, _ := f.auditor.loadReports(t.Context(), kinds, seals{}); (problem == "") == want {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("report CRDs served: want %v", want)
	}
	waitForReports(false)
	f.runAsking(0, "without the CRDs")
	condition := f.status("r").Conditions[0]
	if condition.Reason != policyv1alpha1.ReasonReportsUnavailable || !strings.Contains(condition.Message, "policyreports.wgpolicyk8s.io") {
		t.Errorf("condition = %+v", condition)
	}
	reinstall()
	waitForReports(true)
	f.runAsking(1, "with the CRDs")
	f.expect("r", 1, 1, 0, 0, policyv1alpha1.ReasonComplete)
}

// TestPermissions runs an audit as a user who has nothing but the generated role.
func TestPermissions(t *testing.T) {
	f := newFixture(t)
	role := &rbacv1.ClusterRole{}
	data, err := os.ReadFile(filepath.Join("..", "..", "config", "rbac", "role.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.UnmarshalStrict(data, role); err != nil {
		t.Fatal(err)
	}
	f.create(role)
	bind := func(role string) {
		f.create(&rbacv1.ClusterRoleBinding{
			Name:     role,
			RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role},
			Subjects: []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: "User", Name: "auditor"}},
		})
	}
	bind(role.Name)
	user, err := env.AddUser(envtest.User{Name: "auditor"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	limited, err := client.New(user.Config(), client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, func() error { return limited.List(t.Context(), &corev1.ConfigMapList{}) })

	f.create(&corev1.Secret{Name: "s", Namespace: f.namespace})
	if err := limited.List(t.Context(), &corev1.SecretList{}); !apierrors.IsForbidden(err) {
		t.Errorf("listing Secrets: %v", err)
	}
	if err := limited.Get(t.Context(), client.ObjectKey{Name: "s", Namespace: f.namespace}, &corev1.Secret{}); !apierrors.IsForbidden(err) {
		t.Errorf("reading a Secret: %v", err)
	}
	if err := limited.Create(t.Context(), &corev1.ConfigMap{Name: "x", Namespace: f.namespace}); !apierrors.IsForbidden(err) {
		t.Errorf("creating a ConfigMap: %v", err)
	}

	f.rule("everything", "*")
	f.configMap("bad", bad)
	widget := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "example.com/v1", "kind": "Widget", "metadata": map[string]any{"name": "w", "namespace": f.namespace},
		"spec": map[string]any{"region": bad},
	}}
	f.create(widget)
	f.restart(limited, user.Config())
	f.run()
	status := f.status("everything")
	if !slices.Equal(status.UnreadableKinds, []string{"widgets.example.com: forbidden"}) ||
		status.Conditions[0].Reason != policyv1alpha1.ReasonKindsUnreadable {
		t.Errorf("status = %+v", status)
	}
	if results := f.results(f.namespace); len(results) != 1 || results["bad everything"].Result != resultFail {
		t.Errorf("results = %+v", results)
	}

	// What users add for their CRDs.
	f.create(&rbacv1.ClusterRole{Name: "widgets", Rules: []rbacv1.PolicyRule{
		{APIGroups: []string{"example.com"}, Resources: []string{"*"}, Verbs: []string{"list"}},
	}})
	bind("widgets")
	widgets := &unstructured.UnstructuredList{}
	widgets.SetGroupVersionKind(widget.GroupVersionKind().GroupVersion().WithKind("WidgetList"))
	eventually(t, func() error { return limited.List(t.Context(), widgets) })
	f.run()
	if status := f.status("everything"); len(status.UnreadableKinds) != 0 {
		t.Errorf("unreadable: %v", status.UnreadableKinds)
	}
	if results := f.results(f.namespace); results["w everything"].Result != resultFail {
		t.Errorf("results = %+v", results)
	}
}

func eventually(t *testing.T, try func() error) {
	t.Helper()
	var err error
	for range 100 {
		if err = try(); err == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal(err)
}

// TestRoleCoversBuiltInKinds fails when a new Kubernetes minor adds a kind.
func TestRoleCoversBuiltInKinds(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "config", "rbac", "role.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var role rbacv1.ClusterRole
	if err := yaml.UnmarshalStrict(data, &role); err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{}
	for _, rule := range role.Rules {
		if slices.Contains(rule.APIGroups, "*") || slices.Contains(rule.Resources, "*") || slices.Contains(rule.Verbs, "*") ||
			slices.Contains(rule.Resources, "secrets") {
			t.Errorf("the role is too broad: %+v", rule)
		}
		for _, group := range rule.APIGroups {
			for _, resource := range rule.Resources {
				if slices.Contains(rule.Verbs, "list") && len(rule.ResourceNames) == 0 {
					allowed[resource+"."+group] = true
				}
			}
		}
	}
	kinds, err := served.Discover(discovery.NewDiscoveryClientForConfigOrDie(config))
	if err != nil {
		t.Fatal(err)
	}
	a := &Auditor{}
	everything := &policyv1alpha1.Rule{Spec: policyv1alpha1.RuleSpec{Match: policyv1alpha1.RuleMatch{APIGroups: []string{"*"}}}}
	for _, k := range kinds.Kinds {
		if a.coversKind(everything, k) && k.Resource.Group != "example.com" && !allowed[k.Resource.Resource+"."+k.Resource.Group] {
			t.Errorf("audit may not list %s", k.Resource)
		}
	}
}

func TestOwners(t *testing.T) {
	f := newFixture(t)
	labels := map[string]string{appLabel: "a"}
	template := corev1.PodTemplateSpec{
		Labels: labels,
		Spec:   corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: bad}}},
	}
	replicaSet := &appsv1.ReplicaSet{
		Name: "owner", Namespace: f.namespace,
		Spec: appsv1.ReplicaSetSpec{Selector: &metav1.LabelSelector{MatchLabels: labels}, Template: template},
	}
	f.create(replicaSet)
	pod := func(name string, change func(*metav1.OwnerReference)) {
		reference := metav1.NewControllerRef(replicaSet, appsv1.SchemeGroupVersion.WithKind(replicaSetKind))
		change(reference)
		f.create(&corev1.Pod{
			Name: name, Namespace: f.namespace, Labels: labels, OwnerReferences: []metav1.OwnerReference{*reference},
			Spec: template.Spec,
		})
	}
	pod("created", func(*metav1.OwnerReference) {})
	pod("forged-uid", func(r *metav1.OwnerReference) { r.UID = "00000000-0000-0000-0000-000000000000" })
	pod("forged-kind", func(r *metav1.OwnerReference) { r.APIVersion, r.Kind = "example.com/v1", "Widget" })
	pod("not-controller", func(r *metav1.OwnerReference) { r.Controller = nil })
	f.rule("both", "pods", "replicasets")
	f.rule("only-pods", "pods")
	f.run()
	results := f.results(f.namespace)
	for key, want := range map[string]bool{
		"owner both": true, "created both": false, "created only-pods": true,
		"forged-uid both": true, "forged-kind both": true, "not-controller both": true,
	} {
		if _, got := results[key]; got != want {
			t.Errorf("%s is reported: %v, want %v", key, got, want)
		}
	}
}

func TestExemptions(t *testing.T) {
	f := newFixture(t)
	f.rule("r", "configmaps")
	f.rule("other", "configmaps")
	f.configMap("exempted", bad)
	f.configMap("bad", bad)
	f.runAsking(2, "without exemptions")

	exemption := &policyv1alpha1.Exemption{Name: "e", Namespace: f.namespace, Spec: policyv1alpha1.ExemptionSpec{
		Rules: []string{"r"}, Resources: []policyv1alpha1.ExemptedResource{{Resource: configMapResource, Name: "exempted"}},
		Reason: "Until the migration ends.", ExpiresAt: new(metav1.NewTime(time.Now().Add(10 * time.Minute))),
	}}
	f.create(exemption)
	elsewhere := exemption.DeepCopy()
	elsewhere.ObjectMeta = metav1.ObjectMeta{Name: "elsewhere", Namespace: "default"}
	elsewhere.Spec.Resources[0].Name = "bad"
	f.create(elsewhere)

	if next := f.run(); next > 10*time.Minute+time.Second || next < 9*time.Minute {
		t.Errorf("the next audit is in %s, but the exemption expires before", next)
	}
	status := f.expect("r", 2, 1, 0, 0, policyv1alpha1.ReasonComplete)
	if *status.Exempted != 1 || !strings.Contains(status.Conditions[0].Message, "1 exempted") {
		t.Errorf("status = %+v", status)
	}
	results := f.results(f.namespace)
	skipped := results["exempted r"]
	if skipped.Result != resultSkip || skipped.Message != "Exempted: Until the migration ends." ||
		skipped.Properties[propertyExemption] != "e" || skipped.Properties[propertyExpires] == "" {
		t.Errorf("exempted: %+v", skipped)
	}
	for _, key := range []string{"exempted other", "bad r", "bad other"} {
		if results[key].Result != resultFail {
			t.Errorf("%s: %+v", key, results[key])
		}
	}
	f.runAsking(0, "nothing changed")
	if again := f.results(f.namespace)["exempted r"]; again.Timestamp != skipped.Timestamp {
		t.Errorf("the time changed from %v to %v", skipped.Timestamp, again.Timestamp)
	}

	f.offset += 11 * time.Minute
	f.runAsking(0, "after it expired") // the verdict is still in the cache
	f.expect("r", 2, 2, 0, 0, policyv1alpha1.ReasonComplete)
	if results := f.results(f.namespace); results["exempted r"].Result != resultFail {
		t.Errorf("after it expired: %+v", results["exempted r"])
	}
}

func TestOnlyExempted(t *testing.T) {
	f := newFixture(t)
	f.rule("r", "configmaps")
	cm := f.configMap("exempted", bad)
	f.create(&policyv1alpha1.Exemption{Name: "e", Namespace: f.namespace, Spec: policyv1alpha1.ExemptionSpec{
		Rules: []string{"r"}, Resources: []policyv1alpha1.ExemptedResource{{Resource: configMapResource, Name: "exempted"}}, Reason: "r",
	}})
	f.runAsking(0, "everything is exempted")
	if results := f.results(f.namespace); len(results) != 1 || results["exempted r"].Result != resultSkip {
		t.Errorf("results = %+v", results)
	}
	if err := k8s.Delete(t.Context(), cm); err != nil {
		t.Fatal(err)
	}
	f.run()
	if results := f.results(f.namespace); len(results) != 0 {
		t.Errorf("after it was deleted: %+v", results)
	}
}

// TestFollowUp checks that what the webhook writes survives an audit, and that audit
// notices it.
func TestFollowUp(t *testing.T) {
	f := newFixture(t)
	rule := f.rule("r", "configmaps")
	before := rule.DeepCopy()
	rule.Status.LastAdmittedUnjudged = new(metav1.NewTime(time.Now().Truncate(time.Second)))
	if !admittedUnjudged(before, rule) || admittedUnjudged(rule, rule.DeepCopy()) {
		t.Error("the change isn't noticed, or something else is")
	}
	if err := k8s.Status().Patch(t.Context(), rule, client.MergeFrom(before)); err != nil {
		t.Fatal(err)
	}
	f.run()
	if status := f.status("r"); status.LastAdmittedUnjudged == nil || status.LastAuditTime == nil {
		t.Errorf("status = %+v", status)
	}
	if wait := f.auditor.followUp(); wait != followUpTime {
		t.Errorf("the audit follows after %s", wait)
	}
}

func TestManyViolations(t *testing.T) {
	f := newFixture(t)
	f.config.Concurrency = 16
	f.restart(k8s, config)
	f.judges.explanation = strings.Repeat("界", 900)
	f.rule("r", "configmaps")
	const objects = 300
	for i := range objects {
		f.configMap(fmt.Sprintf("cm-%03d", i), bad)
	}
	f.run()
	f.expect("r", objects, objects, 0, 0, policyv1alpha1.ReasonComplete)
	if results := f.results(f.namespace); len(results) != objects {
		t.Errorf("%d results", len(results))
	}
	if reports := listReports(t, namespacedReport); len(reports) < 2 {
		t.Errorf("%d reports", len(reports))
	}
	f.restart(k8s, config)
	f.runAsking(0, "after a restart")

	if err := k8s.DeleteAllOf(t.Context(), &corev1.ConfigMap{}, client.InNamespace(f.namespace)); err != nil {
		t.Fatal(err)
	}
	f.configMap("last", bad)
	f.run()
	if reports := listReports(t, namespacedReport); len(reports) != 1 {
		t.Errorf("%d reports are left", len(reports))
	}
}

// TestUnwritableReports checks that nothing is paid for that can't be stored.
func TestUnwritableReports(t *testing.T) {
	f := newFixture(t)
	f.rule("r", "configmaps")
	f.configMap("a", bad)
	foreign := &unstructured.Unstructured{Object: map[string]any{"summary": map[string]any{"pass": int64(7)}}}
	foreign.SetGroupVersionKind(reportVersion.WithKind(namespacedReport))
	foreign.SetNamespace(f.namespace)
	foreign.SetName(reportName)
	f.create(foreign)
	f.runAsking(0, "someone else's report is in the way")
	f.expect("r", 1, 0, 0, 1, policyv1alpha1.ReasonReportsUnavailable)
	if err := k8s.Get(t.Context(), client.ObjectKeyFromObject(foreign), foreign); err != nil {
		t.Fatal(err)
	}
	if pass, _, _ := unstructured.NestedInt64(foreign.Object, "summary", "pass"); pass != 7 {
		t.Error("someone else's report was overwritten")
	}
}

// TestExemptedTwice: an object that is exempted from one rule and judged by another is looked
// at twice, but counts once against the limit for exempted objects.
func TestExemptedTwice(t *testing.T) {
	f := newFixture(t)
	r := newRun(f.rule("r", "configmaps"), f.rule("other", "configmaps"))
	f.configMap("x", bad)
	r.Auditor, r.seals, r.started = f.auditor, seals{[]byte("k")}, f.auditor.now()
	r.exemptions = match.NewExemptions([]policyv1alpha1.Exemption{{Name: "e", Namespace: f.namespace, Spec: policyv1alpha1.ExemptionSpec{
		Rules: []string{"r"}, Resources: []policyv1alpha1.ExemptedResource{{Resource: configMapResource, Name: "x"}}, Reason: "r",
	}}})
	object, err := r.lister.one(t.Context(), configMapKind, f.namespace, "x")
	if err != nil {
		t.Fatal(err)
	}
	s, prepared := r.look(t.Context(), configMapKind, object)
	if prepared == nil {
		t.Fatal("the object doesn't have to be judged")
	}
	s.postpone()
	ask, _ := r.next(t.Context(), candidate{kind: configMapKind, namespace: f.namespace, name: "x", id: s.id, tally: s.tally})
	if ask == nil {
		t.Fatalf("the object isn't judged: %s", r.stopMessage)
	}
	if n := r.reportsOf(f.namespace); n.exempt != 1 || r.exempt != 1 || r.exempted["r"] != 1 || r.covered["other"] != 1 {
		t.Errorf("%d results count in the namespace and %d in all; %d exempted, %d covered", n.exempt, r.exempt, r.exempted["r"], r.covered["other"])
	}
}

// TestSlowReports: reports that couldn't be written, because the API server was too slow, are
// written by the next audit.
func TestSlowReports(t *testing.T) {
	f := newFixture(t)
	f.rule("r", "configmaps")
	f.configMap("a", bad)
	watching, err := client.NewWithWatch(config, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	slow := true
	f.restart(interceptor.NewClient(watching, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, object client.Object, o ...client.CreateOption) error {
			// The server can still have done it.
			if err := c.Create(ctx, object, o...); err != nil || !slow || object.GetObjectKind().GroupVersionKind().Kind != namespacedReport {
				return err
			}
			return context.DeadlineExceeded
		},
		Update: func(ctx context.Context, c client.WithWatch, object client.Object, o ...client.UpdateOption) error {
			if slow {
				return context.DeadlineExceeded
			}
			return c.Update(ctx, object, o...)
		},
	}), config)
	f.runAsking(0, "nothing can be stored")
	f.expect("r", 1, 0, 0, 1, policyv1alpha1.ReasonReportsUnavailable)
	slow = false
	f.runAsking(1, "the API server is fast again")
	f.expect("r", 1, 1, 0, 0, policyv1alpha1.ReasonComplete)
	if results := f.results(f.namespace); results["a r"].Result != resultFail {
		t.Errorf("results = %+v", results)
	}
}
