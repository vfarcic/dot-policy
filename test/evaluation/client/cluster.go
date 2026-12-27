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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/judge"
)

const (
	maxWait      = 5 * time.Minute
	maxAuditWait = 30 * time.Minute

	webhookName = "dot-policy-webhook"

	// The fake judges reject what contains it.
	fakeAnnotation = "evaluation.example.com/fake-judges"
	fakeViolation  = "violating"
)

var (
	ruleGVR = policyv1alpha1.SchemeGroupVersion.WithResource("rules")

	reportGVRs = []schema.GroupVersionResource{
		{Group: "wgpolicyk8s.io", Version: "v1alpha2", Resource: "policyreports"},
		{Group: "wgpolicyk8s.io", Version: "v1alpha2", Resource: "clusterpolicyreports"},
	}
)

type cluster struct {
	dynamic   dynamic.Interface
	clientset *kubernetes.Clientset
	warnings  *collector
}

// collector keeps the warnings of the API server.
type collector struct {
	mu   sync.Mutex
	list []string
}

func (c *collector) HandleWarningHeaderWithContext(_ context.Context, code int, _, text string) {
	if code == 299 && text != "" {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.list = append(c.list, text)
	}
}

func (c *collector) take() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	list := c.list
	c.list = nil
	return list
}

// connect never falls back to the kubeconfig of the user.
func connect(kubeconfig string) (*cluster, error) {
	if kubeconfig == "" {
		return nil, errors.New("-kubeconfig is required")
	}
	config, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
	if err != nil {
		return nil, err
	}
	c := &cluster{warnings: &collector{}}
	config.QPS = -1
	config.Timeout = time.Minute
	config.WarningHandlerWithContext = c.warnings
	if c.dynamic, err = dynamic.NewForConfig(config); err != nil {
		return nil, err
	}
	c.clientset, err = kubernetes.NewForConfig(config)
	return c, err
}

var errTooLong = errors.New("it took too long")

// eventually calls the function until it returns an empty reason to wait.
func eventually(ctx context.Context, limit time.Duration, try func() (string, error)) error {
	deadline := time.Now().Add(limit)
	for {
		reason, err := try()
		if err == nil && reason == "" {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.Join(fmt.Errorf("%w, more than %s: %s", errTooLong, limit, reason), err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

func (c *cluster) replaceRules(ctx context.Context, rules []policyv1alpha1.Rule) error {
	client := c.dynamic.Resource(ruleGVR)
	if err := client.DeleteCollection(ctx, metav1.DeleteOptions{}, metav1.ListOptions{}); err != nil {
		return err
	}
	for _, rule := range rules {
		rule.SetGroupVersionKind(policyv1alpha1.SchemeGroupVersion.WithKind("Rule"))
		object, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&rule)
		if err != nil {
			return err
		}
		unstructured.RemoveNestedField(object, "status")
		if _, err := client.Create(ctx, &unstructured.Unstructured{Object: object}, metav1.CreateOptions{}); err != nil {
			return err
		}
	}
	err := eventually(ctx, maxWait, func() (string, error) {
		list, err := c.listRules(ctx)
		if err != nil {
			return "", err
		}
		for _, rule := range list {
			if rule.Spec.Mode == policyv1alpha1.EnforceMode &&
				!meta.IsStatusConditionTrue(rule.Status.Conditions, policyv1alpha1.ConditionEnforced) {
				return "the rule " + rule.Name + " isn't enforced", nil
			}
		}
		configuration, err := c.clientset.AdmissionregistrationV1().ValidatingWebhookConfigurations().
			Get(ctx, webhookName, metav1.GetOptions{})
		if err != nil || len(configuration.Webhooks) > 0 {
			return "", err
		}
		return "the webhook configuration is empty", nil
	})
	if err != nil {
		return err
	}
	select { // rules that only warn don't say whether the API server knows them
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(5 * time.Second):
		return nil
	}
}

func (c *cluster) listRules(ctx context.Context) ([]policyv1alpha1.Rule, error) {
	list, err := c.dynamic.Resource(ruleGVR).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	rules := make([]policyv1alpha1.Rule, len(list.Items))
	for i := range list.Items {
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(list.Items[i].Object, &rules[i]); err != nil {
			return nil, err
		}
	}
	return rules, nil
}

// call is what the meter says about a call to a judge.
type call struct {
	Component    string             `json:"component"`
	Milliseconds int64              `json:"milliseconds"`
	Status       int                `json:"status"`
	InputTokens  int                `json:"inputTokens"`
	OutputTokens int                `json:"outputTokens"`
	CostUSD      float64            `json:"costUSD"`
	Scores       map[string]float64 `json:"scores,omitempty"`
}

type meterState struct {
	Calls    []call  `json:"calls"`
	Ended    int     `json:"ended"`
	InFlight int     `json:"inFlight"`
	Refused  int     `json:"refused"`
	CostUSD  float64 `json:"costUSD"`
}

func (c *cluster) meter(ctx context.Context, since int) (meterState, error) {
	var state meterState
	encoded, err := c.clientset.CoreV1().RESTClient().Get().Namespace("judges").Resource("services").
		Name("judge-meter:8080").SubResource("proxy").Suffix("calls").Param("since", strconv.Itoa(since)).DoRaw(ctx)
	if err != nil {
		return state, fmt.Errorf("the meter doesn't answer: %w", err)
	}
	return state, json.Unmarshal(encoded, &state)
}

const (
	// untilEnded is for a manifest whose judgment is over.
	untilEnded = 0
	// untilQuiet also waits for a call to the LLM that is about to start.
	untilQuiet = 250 * time.Millisecond
)

// quiet waits until no call is running, so that none ends up with the next manifest, and
// returns those since the given number. With a pause, it has to find that twice.
func (c *cluster) quiet(ctx context.Context, since int, pause time.Duration) (state meterState, err error) {
	for seen := -1; ; seen = state.Ended {
		if state, err = c.meter(ctx, since); err != nil {
			return state, err
		}
		if state.Refused > 0 {
			return state, errors.New("the limit on calls or costs is reached")
		}
		if state.InFlight == 0 && (pause == untilEnded || state.Ended == seen) {
			return state, nil
		}
		select {
		case <-ctx.Done():
			return state, ctx.Err()
		case <-time.After(max(pause, 20*time.Millisecond)):
		}
	}
}

// record is a line of a file with results.
type record struct {
	Scenario string `json:"scenario"`
	Run      int    `json:"run"`
	ID       string `json:"id"`
	// Covered are the rules that cover the manifest.
	Covered []string `json:"covered,omitempty"`
	answer
	// Error is an answer that has nothing to do with the rules.
	Error        string   `json:"error,omitempty"`
	Message      string   `json:"message,omitempty"`
	Warnings     []string `json:"warnings,omitempty"`
	Milliseconds int64    `json:"milliseconds,omitempty"`
	Calls        []call   `json:"calls,omitempty"`
}

// mayGoOn reports whether the judges may still be working on it, because of a timeout.
func (r record) mayGoOn() bool { return r.Error != "" || len(r.Unjudged) > 0 || r.Unnamed > 0 }

func (c *cluster) prepare(tc *testCase, rules []string, fake bool) *unstructured.Unstructured {
	object := tc.object.DeepCopy()
	if fake && tc.violated(rules) {
		annotations := object.GetAnnotations()
		if annotations == nil {
			annotations = map[string]string{}
		}
		annotations[fakeAnnotation] = fakeViolation
		object.SetAnnotations(annotations)
	}
	return object
}

func (c *cluster) resource(tc *testCase, namespace string) dynamic.ResourceInterface {
	if tc.resource.Namespaced {
		return c.dynamic.Resource(tc.gvr).Namespace(namespace)
	}
	return c.dynamic.Resource(tc.gvr)
}

// send creates the manifest without storing it, like kubectl create --dry-run=server.
func (c *cluster) send(ctx context.Context, tc *testCase, object *unstructured.Unstructured) record {
	r := record{ID: tc.ID}
	c.warnings.take()
	started := time.Now()
	_, err := c.resource(tc, object.GetNamespace()).Create(ctx, object, metav1.CreateOptions{
		DryRun: []string{metav1.DryRunAll}, FieldValidation: metav1.FieldValidationStrict,
	})
	r.Milliseconds = time.Since(started).Milliseconds()
	r.Warnings = c.warnings.take()
	switch {
	case err == nil:
	case isRejection(err.Error()):
		r.Message = err.Error()
	default:
		r.Error = err.Error()
	}
	r.answer = parse(r.Message, r.Warnings)
	return r
}

// createNamespaces makes those that the manifests name.
func (c *cluster) createNamespaces(ctx context.Context, names []string) error {
	for _, name := range names {
		_, err := c.clientset.CoreV1().Namespaces().Create(ctx,
			&corev1.Namespace{Name: name}, metav1.CreateOptions{})
		if err != nil && !apierrors.IsAlreadyExists(err) {
			return err
		}
	}
	return nil
}

func (c *cluster) preflight(ctx context.Context, d *data, o options, out io.Writer) error {
	namespaces := map[string]bool{}
	for _, tc := range d.cases {
		if tc.resource.Namespaced {
			namespaces[tc.object.GetNamespace()] = true
		}
	}
	if err := c.createNamespaces(ctx, slices.Sorted(maps.Keys(namespaces))); err != nil {
		return err
	}
	var records []record
	var errs []error
	for _, tc := range d.cases {
		r := c.send(ctx, tc, tc.object.DeepCopy())
		r.Scenario, r.Run = "no-rules", 1
		if r.Error != "" || r.Message != "" {
			errs = append(errs, fmt.Errorf("%s: %s%s", tc.ID, r.Error, r.Message))
		}
		records = append(records, r)
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("the API server doesn't accept every manifest:\n%w", err)
	}
	if _, err := fmt.Fprintf(out, "The API server accepts all %d manifests\n", len(records)); err != nil {
		return err
	}
	return write(o.out, "no-rules-1.jsonl", records)
}

// admission sends one manifest after the other, so that calls and time can be told apart.
func (c *cluster) admission(ctx context.Context, d *data, s scenario, o options, out io.Writer) error {
	rules := d.rulesOf(s)
	names := map[string]string{}
	for _, rule := range rules {
		names[judge.OneLine(rule.Spec.Rule)] = rule.Name
	}
	state, err := c.quiet(ctx, 0, untilQuiet)
	if err != nil {
		return err
	}
	var records []record
	var failed error
	for _, tc := range d.casesOf(s) {
		covered := covering(rules, tc)
		before := state.Ended
		r := c.send(ctx, tc, c.prepare(tc, covered, o.fake))
		r.Scenario, r.Run, r.Covered = s.name, o.repeat, covered
		pause := time.Duration(untilEnded)
		if s.mode == policyv1alpha1.AuditMode || r.mayGoOn() {
			pause = untilQuiet
		}
		if state, failed = c.quiet(ctx, before, pause); failed != nil {
			break
		}
		r.Calls = byName(state.Calls, names)
		records = append(records, r)
	}
	// What was paid for is kept.
	err = write(o.out, fmt.Sprintf("%s-%d.jsonl", s.name, o.repeat), records)
	if err != nil || failed != nil {
		return errors.Join(err, failed)
	}
	_, err = fmt.Fprintf(out, "%s, run %d: %d manifests; so far %d calls, $%.4f\n",
		s.name, o.repeat, len(records), state.Ended, state.CostUSD)
	return err
}

// byName replaces the texts of the rules with their names.
func byName(calls []call, names map[string]string) []call {
	for i := range calls {
		scores := map[string]float64{}
		for text, score := range calls[i].Scores {
			scores[names[text]] = score
		}
		calls[i].Scores = scores
	}
	return calls
}

func write[T any](dir, name string, lines []T) error {
	var text strings.Builder
	for _, line := range lines {
		encoded, err := json.Marshal(line)
		if err != nil {
			return err
		}
		text.Write(encoded)
		text.WriteByte('\n')
	}
	return os.WriteFile(filepath.Join(dir, name), []byte(text.String()), 0o644)
}

// key identifies an object in a report.
type key struct{ kind, namespace, name string }

// created says which objects audit should judge. Names repeat in the manifests, so equal ones
// get namespaces of their own, whose names say nothing about the labels. Bare Pods are left
// out, because a quota keeps all Pods from being started.
func (d *data) created(rules []policyv1alpha1.Rule) (objects map[key]*testCase, skipped int) {
	objects = map[key]*testCase{}
	for _, tc := range d.cases {
		name := key{tc.object.GetKind(), tc.object.GetNamespace(), tc.object.GetName()}
		if tc.object.GetKind() == "Pod" || len(covering(rules, tc)) == 0 {
			skipped++
			continue
		}
		for i := 2; tc.resource.Namespaced && objects[name] != nil; i++ {
			name.namespace = fmt.Sprintf("%s-%d", tc.object.GetNamespace(), i)
		}
		if objects[name] != nil {
			skipped++
			continue
		}
		objects[name] = tc
	}
	return objects, skipped
}

// other is what audit says about an object that isn't from the evaluation.
type other struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	Rule      string `json:"rule"`
	Result    string `json:"result"`
}

const auditStatusFile = "audit-status.jsonl"

// audited is what a rule's status says about its audit.
type audited struct {
	Rule      string `json:"rule"`
	Reason    string `json:"reason"`
	Pending   int32  `json:"pending"`
	NotJudged int32  `json:"notJudged"`
}

func auditedOf(rules []policyv1alpha1.Rule) []audited {
	list := make([]audited, 0, len(rules))
	for _, rule := range rules {
		a := audited{Rule: rule.Name, Reason: "never audited"}
		if c := meta.FindStatusCondition(rule.Status.Conditions, policyv1alpha1.ConditionAudited); c != nil {
			a.Reason = c.Reason
		}
		if rule.Status.Pending != nil {
			a.Pending = *rule.Status.Pending
		}
		if rule.Status.NotJudged != nil {
			a.NotJudged = *rule.Status.NotJudged
		}
		list = append(list, a)
	}
	return list
}

// incomplete says why the reports don't have an answer for everything that the rule covers.
// Objects without a result would otherwise look as if they complied. Those that a judge
// couldn't judge have one.
func (a audited) incomplete() string {
	if a.Pending > 0 {
		return fmt.Sprintf("%s has %d pending objects (%s)", a.Rule, a.Pending, a.Reason)
	}
	if a.Reason != policyv1alpha1.ReasonComplete && a.Reason != policyv1alpha1.ReasonNotJudged {
		return a.Rule + ": " + a.Reason
	}
	return ""
}

func unfinished(list []audited) string {
	for _, a := range list {
		if reason := a.incomplete(); reason != "" {
			return reason
		}
	}
	return ""
}

func (c *cluster) audit(ctx context.Context, d *data, s scenario, o options, out io.Writer) error {
	rules := d.rulesOf(s)
	objects, skipped := d.created(rules)
	before, err := c.quiet(ctx, 0, untilQuiet)
	if err != nil {
		return err
	}
	// They exist before there are rules, as in a cluster that gets dot-policy later.
	if err := c.dynamic.Resource(ruleGVR).DeleteCollection(ctx, metav1.DeleteOptions{}, metav1.ListOptions{}); err != nil {
		return err
	}
	if err := c.createObjects(ctx, objects, rules, o.fake); err != nil {
		return err
	}
	if err := c.replaceRules(ctx, rules); err != nil {
		return err
	}
	started := time.Now()
	var progress []audited
	err = eventually(ctx, maxAuditWait, func() (string, error) {
		state, err := c.meter(ctx, before.Ended)
		if err != nil {
			return "", err
		}
		list, err := c.listRules(ctx)
		if err != nil {
			return "", err
		}
		progress = auditedOf(list)
		if state.Refused > 0 { // it can't go on. What was paid for is kept.
			return "", nil
		}
		return unfinished(progress), nil
	})
	if err != nil && !errors.Is(err, errTooLong) {
		return err
	}
	took := time.Since(started).Round(time.Second)
	state, failed := c.quiet(ctx, before.Ended, untilQuiet)
	records, others, err := c.readReports(ctx, objects, rules)
	if err != nil {
		return err
	}
	names := map[string]string{}
	for _, rule := range rules {
		names[judge.OneLine(rule.Spec.Rule)] = rule.Name
	}
	calls := byName(state.Calls, names)
	if err := errors.Join(
		write(o.out, "audit-1.jsonl", records), write(o.out, "audit-others.jsonl", others),
		write(o.out, "audit-calls.jsonl", calls), write(o.out, auditStatusFile, progress),
		failed,
	); err != nil {
		return err
	}
	// The summary fails then, but the other scenarios still get theirs.
	if reason := unfinished(progress); reason != "" {
		if _, err := fmt.Fprintf(out, "audit: not finished after %s: %s\n", took, reason); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintf(out, "audit: %d objects of the evaluation, %s, %d left out, "+
		"and %d results for others; so far %d calls, $%.4f\n",
		len(records), took, skipped, len(others), state.Ended, state.CostUSD)
	return err
}

func (c *cluster) createObjects(ctx context.Context, objects map[key]*testCase, rules []policyv1alpha1.Rule,
	fake bool) error {
	namespaces := map[string]bool{}
	for name, tc := range objects {
		if tc.resource.Namespaced {
			namespaces[name.namespace] = true
		}
	}
	if err := c.createNamespaces(ctx, slices.Sorted(maps.Keys(namespaces))); err != nil {
		return err
	}
	for namespace := range namespaces {
		quota := &corev1.ResourceQuota{Name: "nothing-runs", Spec: corev1.ResourceQuotaSpec{
			Hard: corev1.ResourceList{corev1.ResourcePods: resource.MustParse("0")},
		}}
		if _, err := c.clientset.CoreV1().ResourceQuotas(namespace).Create(ctx, quota, metav1.CreateOptions{}); err != nil {
			return err
		}
	}
	for name, tc := range objects {
		object := c.prepare(tc, covering(rules, tc), fake)
		if tc.resource.Namespaced {
			object.SetNamespace(name.namespace)
		}
		// Kubernetes creates the roles that others extend, and the quota takes a moment.
		if _, err := c.resource(tc, name.namespace).Create(ctx, object, metav1.CreateOptions{}); err != nil {
			return fmt.Errorf("%s: %w", tc.ID, err)
		}
	}
	return nil
}

func (c *cluster) readReports(ctx context.Context, objects map[key]*testCase, rules []policyv1alpha1.Rule) (
	[]record, []other, error) {
	records := map[string]*record{}
	for _, tc := range objects {
		records[tc.ID] = &record{Scenario: auditScenario, Run: 1, ID: tc.ID, Covered: covering(rules, tc)}
	}
	others := []other{}
	for _, gvr := range reportGVRs {
		list, err := c.dynamic.Resource(gvr).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, nil, err
		}
		for _, item := range list.Items {
			var report struct {
				Results []struct {
					Policy    string                   `json:"policy"`
					Result    string                   `json:"result"`
					Message   string                   `json:"message"`
					Resources []corev1.ObjectReference `json:"resources"`
				} `json:"results"`
			}
			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(item.Object, &report); err != nil {
				return nil, nil, err
			}
			for _, result := range report.Results {
				for _, r := range result.Resources {
					tc := objects[key{r.Kind, r.Namespace, r.Name}]
					if tc == nil {
						others = append(others, other{r.Kind, r.Namespace, r.Name, result.Policy, result.Result})
						continue
					}
					rec := records[tc.ID]
					if result.Result == "fail" {
						rec.Rejected = append(rec.Rejected, result.Policy)
						rec.Message += result.Policy + ": " + result.Message + "\n"
					} else {
						rec.Unjudged = append(rec.Unjudged, result.Policy)
					}
				}
			}
		}
	}
	sorted := make([]record, 0, len(records))
	for _, id := range slices.Sorted(maps.Keys(records)) {
		sorted = append(sorted, *records[id])
	}
	return sorted, others, nil
}
