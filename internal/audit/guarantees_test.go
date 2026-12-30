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
	"encoding/json"
	"errors"
	"fmt"
	goruntime "runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/judge"
)

// The tests in this file check that nothing is shown as compliant that wasn't judged so,
// and that no user, namespace or object can stop audit for the others.

// reportQuota is what a ResourceQuota limits to keep reports from being created.
const reportQuota = "count/policyreports.wgpolicyk8s.io"

const appLabel = "app"

// newText is what a rule says after a change.
const newText = "Something else."

// diskName is the claim template of the StatefulSets.
const diskName = "disk"

// report reads one of audit's reports.
func (f *fixture) report(namespace, name string) *policyReport {
	f.Helper()
	object := &unstructured.Unstructured{}
	object.SetGroupVersionKind(reportVersion.WithKind(reportKind(namespace)))
	if err := k8s.Get(f.Context(), client.ObjectKey{Namespace: namespace, Name: name}, object); err != nil {
		f.Fatal(err)
	}
	report := &policyReport{}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(object.Object, report); err != nil {
		f.Fatal(err)
	}
	return report
}

// edit changes a report as a user can.
func (f *fixture) edit(report *policyReport) {
	f.Helper()
	content, err := runtime.DefaultUnstructuredConverter.ToUnstructured(report)
	if err != nil {
		f.Fatal(err)
	}
	if err := k8s.Update(f.Context(), &unstructured.Unstructured{Object: content}); err != nil {
		f.Fatal(err)
	}
}

func (f *fixture) update(object client.Object, change func()) {
	f.Helper()
	if err := k8s.Get(f.Context(), client.ObjectKeyFromObject(object), object); err != nil {
		f.Fatal(err)
	}
	change()
	if err := k8s.Update(f.Context(), object); err != nil {
		f.Fatal(err)
	}
}

// pause makes the judges look as if they were down.
func (f *fixture) pause() {
	f.auditor.breaker.retryAt, f.auditor.breaker.message = f.auditor.now().Add(time.Hour), "the judges are down"
}

func (f *fixture) otherNamespace(name string) string {
	f.Helper()
	ns := &corev1.Namespace{GenerateName: name + "-"}
	if err := k8s.Create(f.Context(), ns); err != nil {
		f.Fatal(err)
	}
	return ns.Name
}

func TestForgedCompliance(t *testing.T) {
	marks := func(f *fixture, data []byte, seal string) map[string]string {
		annotation, err := json.Marshal(sealedMarks{seal, map[string][]byte{configMapResource: data}})
		if err != nil {
			f.Fatal(err)
		}
		return map[string]string{compliantAnnotation: string(annotation)}
	}
	for name, forge := range map[string]func(*fixture, *policyReport){
		"the fingerprint as a mark": func(f *fixture, r *policyReport) {
			mark, _ := parseSeal(r.Results[0].Properties[propertyFingerprint])
			r.Metadata.Annotations, r.Results = marks(f, append(mark[:], 0, 2), r.Results[0].Properties[propertySeal]), nil
		},
		"the seal as a mark": func(f *fixture, r *policyReport) {
			mark, _ := parseSeal(r.Results[0].Properties[propertySeal])
			r.Metadata.Annotations, r.Results = marks(f, append(mark[:], 0, 2), mark.String()), nil
		},
		"another object's mark": func(_ *fixture, r *policyReport) { r.Results = nil },
		"one result deleted":    func(_ *fixture, r *policyReport) { r.Results = r.Results[:1] },
		"one result turned into a pass": func(_ *fixture, r *policyReport) {
			r.Results = r.Results[:1]
			r.Results[0].Properties[propertyPassed] = "1"
		},
		"both results for the same rule": func(_ *fixture, r *policyReport) { r.Results[1].Policy = r.Results[0].Policy },
		"another outcome": func(_ *fixture, r *policyReport) {
			for i := range r.Results {
				r.Results[i].Properties[propertyOutcome] = string(judge.Passed)
			}
		},
		"never due again": func(_ *fixture, r *policyReport) {
			for i := range r.Results {
				r.Results[i].Properties[propertyOutcome] = string(judge.ManifestTooBig)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.rule("a", "configmaps")
			f.rule("b", "configmaps")
			f.configMap("x", bad)
			f.configMap(harmless, "fine")
			f.runAsking(2, "first audit")
			report := f.report(f.namespace, reportName)
			forge(f, report)
			f.edit(report)
			f.restart(k8s, config) // the engine also remembers verdicts
			want := 1
			if strings.HasSuffix(name, "as a mark") {
				want = 2 // the good object's mark is gone too
			}
			f.runAsking(want, "after the edit")
			f.expect("a", 2, 1, 0, 0, policyv1alpha1.ReasonComplete)
			f.expect("b", 2, 1, 0, 0, policyv1alpha1.ReasonComplete)
			if len(f.results(f.namespace)) != 2 {
				t.Errorf("results = %+v", f.results(f.namespace))
			}
		})
	}
}

// TestLostViolation: a violation is dropped because its rule doesn't cover the object any
// more, and nobody could judge what is left. Then the rule covers it again.
func TestLostViolation(t *testing.T) {
	f := newFixture(t)
	f.rule("a", "configmaps")
	b := f.rule("b", "configmaps")
	f.configMap("x", bad)
	f.run()
	f.update(b, func() { b.Spec.Match.Namespaces.Exclude = []string{f.namespace} })
	f.pause()
	f.run()
	f.expect("a", 1, 1, 0, 1, policyv1alpha1.ReasonJudgeFailing)
	f.update(b, func() { b.Spec.Match.Namespaces.Exclude = nil })
	f.restart(k8s, config)
	f.run()
	f.expect("a", 1, 1, 0, 0, policyv1alpha1.ReasonComplete)
	f.expect("b", 1, 1, 0, 0, policyv1alpha1.ReasonComplete)
}

// TestViolationSurvivesFailures: an object violates two rules. Then a rule changes, and
// the judges fail. What was found stays until there is an answer.
func TestViolationSurvivesFailures(t *testing.T) {
	for name, failure := range map[string]struct{ model, llm error }{
		"the decision model is down": {model: &judge.Error{Reason: judge.ReasonUnavailable, Message: "down"}},
		"the LLM is down":            {llm: &judge.Error{Reason: judge.ReasonTimeout, Message: "too late"}},
		"the LLM refuses":            {llm: &judge.Error{Reason: judge.ReasonRefused, Message: "no"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.rule("a", "configmaps")
			b := f.rule("b", "configmaps")
			cm := f.configMap("x", bad)
			f.run()
			found := f.results(f.namespace)["x a"]
			f.update(b, func() { b.Spec.Rule = newText })
			f.judges.fail(failure.model, failure.llm)
			check := func(when string) {
				t.Helper()
				for _, rule := range []string{"a", "b"} {
					f.expect(rule, 1, 1, 1, 0, policyv1alpha1.ReasonNotJudged)
					result := f.results(f.namespace)["x "+rule]
					if result.Result != resultFail || result.Message != found.Message || result.Timestamp != found.Timestamp ||
						result.Properties[propertyOutdated] != propertyTrue || result.Properties[propertyReason] == "" {
						t.Errorf("%s: %+v", when, result)
					}
				}
			}
			f.runAsking(1, "after the change")
			check("after the change")
			f.restart(k8s, config)
			f.runAsking(0, "at once, after a restart")
			f.offset += minBackoff + time.Second
			f.runAsking(1, "after the first delay")
			check("after another failure")
			f.offset += minBackoff + time.Second
			f.runAsking(0, "after the first delay again")

			f.judges.fail(nil, nil)
			f.offset += time.Hour
			f.runAsking(1, "when the judges work again")
			f.expect("a", 1, 1, 0, 0, policyv1alpha1.ReasonComplete)
			if result := f.results(f.namespace)["x a"]; result.Properties[propertyOutdated] != "" || result.Timestamp == found.Timestamp {
				t.Errorf("after an answer: %+v", result)
			}

			// An answer ends it, also if the object complies now.
			f.update(cm, func() { cm.Data[noteKey] = "fine" })
			f.judges.fail(&judge.Error{Reason: judge.ReasonRefused, Message: "no"}, nil)
			f.run()
			f.expect("a", 1, 1, 1, 0, policyv1alpha1.ReasonNotJudged)
			f.judges.fail(nil, nil)
			f.offset += time.Hour
			f.run()
			f.expect("a", 1, 0, 0, 0, policyv1alpha1.ReasonComplete)
		})
	}
}

func TestOutdatedEnds(t *testing.T) {
	f := newFixture(t)
	f.rule("a", "configmaps")
	cm := f.configMap("x", bad)
	f.run()
	outdated := func() string { return f.results(f.namespace)["x a"].Properties[propertyOutdated] }
	f.update(cm, func() { cm.Data[noteKey] = bad + "2" })
	f.pause()
	f.run()
	if outdated() != propertyTrue {
		t.Error("a violation of a changed object isn't outdated")
	}
	f.update(cm, func() { cm.Data[noteKey] = bad })
	f.restart(k8s, config)
	f.runAsking(0, "after the change was undone")
	if outdated() != "" {
		t.Error("the verdict is current, but still outdated")
	}
}

// TestOneNamespaceCannotStopAudit checks reports that can't be written.
func TestOneNamespaceCannotStopAudit(t *testing.T) {
	f := newFixture(t)
	f.rule("r", "configmaps")
	namespaces := make([]string, 0, 5)
	namespaces = append(namespaces, f.otherNamespace("a-quota"))
	hard := corev1.ResourceList{reportQuota: resource.MustParse("0")}
	quota := &corev1.ResourceQuota{Name: "q", Namespace: namespaces[0], Spec: corev1.ResourceQuotaSpec{Hard: hard}}
	f.create(quota)
	quota.Status = corev1.ResourceQuotaStatus{Hard: hard, Used: hard} // no controller does it here
	if err := k8s.Status().Update(t.Context(), quota); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		namespace := f.otherNamespace("a-foreign")
		namespaces = append(namespaces, namespace)
		foreign := &unstructured.Unstructured{Object: map[string]any{}}
		foreign.SetGroupVersionKind(reportVersion.WithKind(namespacedReport))
		foreign.SetNamespace(namespace)
		foreign.SetName(reportName)
		f.create(foreign)
	}
	// The API server needs a moment to see the quota.
	eventually(t, func() error {
		report := &unstructured.Unstructured{Object: map[string]any{}}
		report.SetGroupVersionKind(reportVersion.WithKind(namespacedReport))
		report.SetNamespace(namespaces[0])
		report.SetName("try")
		if err := k8s.Create(t.Context(), report, client.DryRunAll); err == nil {
			return errors.New("the quota has no effect")
		}
		return nil
	})
	for _, namespace := range namespaces {
		f.create(&corev1.ConfigMap{Name: "c", Namespace: namespace, Data: map[string]string{noteKey: bad}})
	}
	f.configMap("victim", bad)
	f.runAsking(1, "with namespaces that can't be written")
	status := f.expect("r", 6, 1, 0, 5, policyv1alpha1.ReasonReportsUnavailable)
	if !strings.Contains(status.Conditions[0].Message, "5 namespaces") {
		t.Errorf("message = %s", status.Conditions[0].Message)
	}
	if f.results(f.namespace)["victim r"].Result != resultFail {
		t.Error("the violation in another namespace isn't reported")
	}
}

// TestUnstableObjects checks that objects that change all the time, in the same namespace
// or in another one, don't keep the others from being judged.
func TestUnstableObjects(t *testing.T) {
	f := newFixture(t)
	f.config.MaxJudgments = 5
	f.restart(k8s, config)
	f.rule("r", "configmaps", "storageclasses")
	unstable := make([]*corev1.ConfigMap, 20)
	for i := range unstable {
		unstable[i] = f.configMap(fmt.Sprintf("a-%02d", i), "0")
	}
	f.configMap("z", bad)
	f.create(&storagev1.StorageClass{Name: "class", Provisioner: "example.com/" + bad})
	violations := func() int { return len(f.results(f.namespace)) + len(f.results("")) }
	audits := 0
	for ; violations() < 2 && audits < 6; audits++ {
		f.runAsking(5, "with a limit")
		for _, cm := range unstable {
			f.update(cm, func() { cm.Data[noteKey] = fmt.Sprint("changed ", audits) })
		}
	}
	// 22 objects take five audits.
	if violations() != 2 || audits > 5 {
		t.Errorf("%d violations after %d audits", violations(), audits)
	}
}

// TestPoisonousObjects checks objects that make a judge fail as if it were down.
func TestPoisonousObjects(t *testing.T) {
	f := newFixture(t)
	const poison, good = 12, 20
	f.judges.poison = "poisonous"
	f.rule("r", "configmaps")
	for i := range poison {
		f.configMap(fmt.Sprintf("a-%02d", i), bad+" poisonous")
	}
	for i := range good {
		f.configMap(fmt.Sprintf("b-%02d", i), bad)
	}
	for range 8 {
		f.offset += f.run() + time.Second
	}
	if *f.status("r").Violations != good {
		t.Errorf("status = %+v", f.status("r"))
	}
}

func TestDailyLimitLasts(t *testing.T) {
	f := newFixture(t)
	secret := &corev1.Secret{Name: "state", Namespace: f.namespace, Data: map[string][]byte{"tls.crt": []byte("c")}}
	f.create(secret)
	f.state = NewState(k8s, client.ObjectKeyFromObject(secret))
	f.config.MaxPerDay = 4
	f.restart(k8s, config)
	rule := f.rule("r", "configmaps")
	for _, name := range []string{"a", "b", "c"} {
		f.configMap(name, bad)
	}
	f.runAsking(3, "first audit")
	f.update(rule, func() { rule.Spec.Rule = newText })
	f.state = NewState(k8s, client.ObjectKeyFromObject(secret))
	f.restart(k8s, config)
	f.runAsking(1, "after a change of the rule and a restart")
	status := f.expect("r", 3, 3, 0, 2, policyv1alpha1.ReasonDailyLimitReached)
	if message := status.Conditions[0].Message; !strings.Contains(message, "limit of 4 judgments per day") {
		t.Errorf("message = %s", message)
	}
	f.offset += day
	f.runAsking(2, "the next day")
	f.expect("r", 3, 3, 0, 0, policyv1alpha1.ReasonComplete)
	f.restart(k8s, config)
	f.runAsking(0, "with the key from the Secret")

	if err := k8s.Get(t.Context(), client.ObjectKeyFromObject(secret), secret); err != nil {
		t.Fatal(err)
	}
	if string(secret.Data["tls.crt"]) != "c" || len(secret.Data[keyEntry]) != keyBytes {
		t.Errorf("the Secret has %d entries, the key %d bytes", len(secret.Data), len(secret.Data[keyEntry]))
	}
}

// TestNewKey changes the key as docs/audit.md says.
func TestNewKey(t *testing.T) {
	f := newFixture(t)
	secret := &corev1.Secret{Name: "state", Namespace: f.namespace}
	f.create(secret)
	f.state = NewState(k8s, client.ObjectKeyFromObject(secret))
	f.restart(k8s, config)
	f.rule("r", "configmaps")
	f.configMap("a", bad)
	f.configMap("b", "fine")
	f.runAsking(2, "first audit")
	before := f.results(f.namespace)["a r"].Properties[propertySeal]
	patch := client.RawPatch(types.JSONPatchType, []byte(`[{"op": "remove", "path": "/data/audit-key"}]`))
	removeKey := func() {
		t.Helper()
		if err := k8s.Patch(t.Context(), secret, patch); err != nil {
			t.Fatal(err)
		}
	}
	removeKey()
	f.runAsking(0, "with a new key, while the engine remembers the verdicts")
	f.expect("r", 2, 1, 0, 0, policyv1alpha1.ReasonComplete)
	if f.results(f.namespace)["a r"].Properties[propertySeal] == before {
		t.Error("the old seal is still used")
	}
	removeKey()
	f.restart(k8s, config)
	f.runAsking(2, "with a new key, after a restart")
	if used, err := f.state.giveBack(t.Context(), 0, f.auditor.now()); err != nil || used.Judgments != 4 {
		t.Errorf("usage = %+v, %v", used, err)
	}
}

// TestStatusIsNotCurrent checks audits that fail or never finish.
func TestStatusIsNotCurrent(t *testing.T) {
	f := newFixture(t)
	rule := f.rule("r", "configmaps")
	f.configMap("x", bad)
	condition := func() metav1.Condition {
		t.Helper()
		return *meta.FindStatusCondition(f.status("r").Conditions, policyv1alpha1.ConditionAudited)
	}
	f.run()
	if status := f.status("r"); condition().Status != metav1.ConditionTrue || status.LastAuditStarted == nil {
		t.Errorf("status = %+v", status)
	}

	rules, err := f.auditor.listRules(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	f.auditor.begin(t.Context(), rules, f.auditor.now().Add(time.Minute)) // and then the manager is killed
	if condition().Status != metav1.ConditionTrue {
		t.Error("an audit that has just started changes the condition")
	}
	if rules, err = f.auditor.listRules(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.auditor.begin(t.Context(), rules, f.auditor.now().Add(2*time.Minute))
	if c := condition(); c.Status != metav1.ConditionUnknown || c.Reason != policyv1alpha1.ReasonUnfinished ||
		!strings.Contains(c.Message, "didn't finish") {
		t.Errorf("after an audit that didn't finish: %+v", c)
	}

	f.offset += 3 * time.Minute
	f.run()
	f.expect("r", 1, 1, 0, 0, policyv1alpha1.ReasonComplete)
	f.update(rule, func() { rule.Spec.Rule = newText })
	if rules, err = f.auditor.listRules(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.auditor.begin(t.Context(), rules, f.auditor.now())
	if c := condition(); c.Status != metav1.ConditionUnknown || !strings.Contains(c.Message, "rule changed") {
		t.Errorf("after a change of the rule: %+v", c)
	}

	f.state = NewState(k8s, client.ObjectKey{Namespace: f.namespace, Name: "missing"})
	f.restart(k8s, config)
	if _, err := f.auditor.Run(t.Context()); err == nil {
		t.Error("an audit without its Secret succeeds")
	}
	if c := condition(); c.Status != metav1.ConditionFalse || c.Reason != policyv1alpha1.ReasonAuditFailed ||
		!strings.Contains(c.Message, f.namespace+"/missing") {
		t.Errorf("after an audit that failed: %+v", c)
	}
}

func TestNeverAuditedKinds(t *testing.T) {
	f := newFixture(t)
	f.rule("only", "endpointslices", "endpoints")
	f.rule("mixed", "endpoints", "configmaps")
	f.rule("everything", "*")
	group := f.rule("group", "*")
	f.update(group, func() { group.Spec.Match.APIGroups = []string{"discovery.k8s.io"} })
	f.configMap("x", "fine")
	f.run()
	for name, want := range map[string][]string{
		"only":  {"endpoints: never audited", "endpointslices.discovery.k8s.io: never audited"},
		"mixed": {"endpoints: never audited"}, "group": {"endpointslices.discovery.k8s.io: never audited"}, "everything": nil,
	} {
		status := f.status(name)
		reason := policyv1alpha1.ReasonKindsNotAudited
		if want == nil {
			reason = policyv1alpha1.ReasonComplete
		}
		if !slices.Equal(status.UnreadableKinds, want) || status.Conditions[0].Reason != reason {
			t.Errorf("%s: %v, %+v", name, status.UnreadableKinds, status.Conditions[0])
		}
	}
}

// TestForeignReports checks that reports with audit's label but other names are neither
// read nor deleted, and that a huge one is replaced.
func TestForeignReports(t *testing.T) {
	f := newFixture(t)
	f.rule("r", "configmaps")
	f.configMap("x", bad)
	create := func(name string, results int) {
		report := emptyReport(f.namespace, 0)
		report.Metadata.Name = name
		for range results {
			report.Results = append(report.Results, reportResult{Policy: "p", Result: resultFail, Message: strings.Repeat("x", 1000)})
		}
		content, err := runtime.DefaultUnstructuredConverter.ToUnstructured(report)
		if err != nil {
			t.Fatal(err)
		}
		f.create(&unstructured.Unstructured{Object: content})
	}
	create("dot-policy-065", 1)
	create("dot-policy-3", 1200)
	f.run()
	if f.report(f.namespace, "dot-policy-065").Results[0].Policy != "p" {
		t.Error("a report that isn't audit's was changed")
	}
	if results := f.report(f.namespace, reportName).Results; len(results) != 1 || results[0].Policy != "r" {
		t.Errorf("results = %+v", results)
	}
	if reports := listReports(t, namespacedReport); len(reports) != 2 {
		t.Errorf("%d reports", len(reports))
	}
}

// TestFullReports checks that a namespace whose reports have no room left isn't judged,
// and that a quota which allows only one report doesn't cause the same judgments again
// and again.
func TestFullReports(t *testing.T) {
	f := newFixture(t)
	f.config.Concurrency = 1
	f.judges.explanation = strings.Repeat("x", 1000)
	f.restart(k8s, config)
	f.rule("r", "configmaps")
	other := f.otherNamespace("other")
	f.create(&corev1.ConfigMap{Name: "victim", Namespace: other, Data: map[string]string{noteKey: bad}})
	hard := corev1.ResourceList{reportQuota: resource.MustParse("1")}
	quota := &corev1.ResourceQuota{Name: "q", Namespace: f.namespace, Spec: corev1.ResourceQuotaSpec{Hard: hard}}
	f.create(quota)
	quota.Status = corev1.ResourceQuotaStatus{Hard: hard, Used: corev1.ResourceList{reportQuota: resource.MustParse("0")}}
	if err := k8s.Status().Update(t.Context(), quota); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second) // until the API server has seen it
	const objects = 400     // more than fit
	var creating sync.WaitGroup
	for i := range objects {
		creating.Go(func() { f.configMap(fmt.Sprintf("cm-%03d", i), bad) })
	}
	creating.Wait()
	f.judges.asked()
	f.run()
	judged := f.judges.asked()
	if judged < 100 || judged >= objects {
		t.Errorf("%d objects were judged", judged)
	}
	f.expect("r", objects+1, int32(judged), 0, int32(objects+1-judged), policyv1alpha1.ReasonReportsUnavailable)
	if stored := len(f.results(f.namespace)) + len(f.results(other)); stored != judged {
		t.Errorf("%d judgments were stored, but %d were paid for", stored, judged)
	}
	f.runAsking(0, "without room")
}

// TestPodsThatDiffer checks Pods that aren't what their owner says.
func TestPodsThatDiffer(t *testing.T) {
	f := newFixture(t)
	labels := map[string]string{appLabel: "a"}
	spec := corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: harmless}}}
	replicaSet := &appsv1.ReplicaSet{Name: "owner", Namespace: f.namespace, Spec: appsv1.ReplicaSetSpec{
		Selector: &metav1.LabelSelector{MatchLabels: labels}, Template: corev1.PodTemplateSpec{Labels: labels, Spec: spec},
	}}
	f.create(replicaSet)
	pod := func(name string, change func(*corev1.PodSpec)) *corev1.Pod {
		p := &corev1.Pod{
			Name: name, Namespace: f.namespace, Labels: labels, Spec: *spec.DeepCopy(),
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(replicaSet, appsv1.SchemeGroupVersion.WithKind(replicaSetKind))},
		}
		change(&p.Spec)
		f.create(p)
		return p
	}
	pod("same", func(*corev1.PodSpec) {})
	pod("other-container", func(s *corev1.PodSpec) {
		s.Containers = append(s.Containers, corev1.Container{Name: "miner", Image: bad})
	})
	updated := pod("updated", func(*corev1.PodSpec) {})
	f.update(updated, func() { updated.Spec.Containers[0].Image = bad })
	debugged := pod("debugged", func(*corev1.PodSpec) {})
	debugged.Spec.EphemeralContainers = []corev1.EphemeralContainer{{
		Name: "debug", Image: bad, TerminationMessagePolicy: corev1.TerminationMessageReadFile,
	}}
	if err := k8s.SubResource("ephemeralcontainers").Update(t.Context(), debugged); err != nil {
		t.Fatal(err)
	}
	// These look like what Kubernetes adds.
	pod("secret-as-token", func(s *corev1.PodSpec) {
		s.Volumes = []corev1.Volume{{Name: "kube-api-access-x", Projected: &corev1.ProjectedVolumeSource{
			Sources: []corev1.VolumeProjection{{Secret: &corev1.SecretProjection{Name: bad}}},
		}}}
		s.Containers[0].VolumeMounts = []corev1.VolumeMount{{
			Name: "kube-api-access-x", MountPath: "/var/run/secrets/kubernetes.io/serviceaccount", ReadOnly: true,
		}}
	})
	pod("secret-as-index", func(s *corev1.PodSpec) {
		s.Containers[0].Env = []corev1.EnvVar{{Name: "JOB_COMPLETION_INDEX", ValueFrom: &corev1.EnvVarSource{
			SecretKeyRef: &corev1.SecretKeySelector{Name: bad, Key: "k"},
		}}}
	})
	pod("node-selector", func(s *corev1.PodSpec) { s.NodeSelector = map[string]string{"pool": bad} })
	pod("toleration", func(s *corev1.PodSpec) {
		s.Tolerations = []corev1.Toleration{{Key: bad, Operator: corev1.TolerationOpExists}}
	})
	pod("token", func(s *corev1.PodSpec) { s.AutomountServiceAccountToken = new(true) })
	f.rule("r", "pods", "replicasets")
	f.runAsking(9, "the owner and what differs from it")
	f.expect("r", 9, 7, 0, 0, policyv1alpha1.ReasonComplete)
	results := f.results(f.namespace)
	for _, name := range []string{"other-container", "updated", "debugged", "secret-as-token", "secret-as-index", "node-selector", "toleration"} {
		if results[name+" r"].Result != resultFail {
			t.Errorf("%s isn't reported", name)
		}
	}
}

// TestCraftedOwners checks objects that point at an owner that has nothing to do with
// them. Users can write such references, also in the claim templates of a StatefulSet.
func TestCraftedOwners(t *testing.T) {
	f := newFixture(t)
	labels := map[string]string{appLabel: "a"}
	template := func(image string) corev1.PodTemplateSpec {
		return corev1.PodTemplateSpec{Labels: labels, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: image}}}}
	}
	selector := &metav1.LabelSelector{MatchLabels: labels}
	claim := func(size string) corev1.PersistentVolumeClaimSpec {
		return corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			Resources:   corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse(size)}},
		}
	}
	owned := func(name string, owner client.Object, kind schema.GroupVersionKind) metav1.ObjectMeta {
		return metav1.ObjectMeta{Name: name, Namespace: f.namespace, OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(owner, kind)}}
	}

	pod := &corev1.Pod{Name: "pod", Namespace: f.namespace, Spec: template(harmless).Spec}
	pod.Spec.Volumes = []corev1.Volume{{Name: "data", Ephemeral: &corev1.EphemeralVolumeSource{
		VolumeClaimTemplate: &corev1.PersistentVolumeClaimTemplate{Spec: claim("1Gi")},
	}}}
	f.create(pod)
	set := &appsv1.StatefulSet{Name: "set", Namespace: f.namespace, Spec: appsv1.StatefulSetSpec{
		Selector: selector, Template: template(harmless),
		VolumeClaimTemplates: []corev1.PersistentVolumeClaim{{Name: diskName, Spec: claim("2Gi")}},
	}}
	f.create(set)
	deployment := &appsv1.Deployment{Name: "deployment", Namespace: f.namespace, Spec: appsv1.DeploymentSpec{Selector: selector, Template: template(harmless)}}
	f.create(deployment)
	cronJob := &batchv1.CronJob{Name: "cronjob", Namespace: f.namespace, Spec: batchv1.CronJobSpec{Schedule: "0 0 1 1 *", JobTemplate: batchv1.JobTemplateSpec{
		Spec: batchv1.JobSpec{Template: template(harmless)},
	}}}
	cronJob.Spec.JobTemplate.Spec.Template.Spec.RestartPolicy = corev1.RestartPolicyNever
	f.create(cronJob)

	podKind, setKind := corev1.SchemeGroupVersion.WithKind("Pod"), appsv1.SchemeGroupVersion.WithKind("StatefulSet")
	newClaim := func(name, size string, owner client.Object, kind schema.GroupVersionKind) {
		c := &corev1.PersistentVolumeClaim{Spec: claim(size)}
		c.ObjectMeta = owned(name, owner, kind)
		f.create(c)
	}
	newClaim("pod-data", "1Gi", pod, podKind)
	newClaim("pod-other", "1Gi", pod, podKind) // the Pod has no such volume
	newClaim("disk-set-0", "2Gi", set, setKind)
	newClaim("disk-set-1", "9Gi", set, setKind)
	newClaim("other-set-0", "2Gi", set, setKind)
	newClaim("disk-set-2", "2Gi", pod, podKind) // from a crafted template
	replicaSet := func(name, image string, replicas int32) {
		r := &appsv1.ReplicaSet{Spec: appsv1.ReplicaSetSpec{Replicas: &replicas, Selector: selector, Template: template(image)}}
		r.ObjectMeta = owned(name, deployment, appsv1.SchemeGroupVersion.WithKind("Deployment"))
		f.create(r)
	}
	replicaSet("current", harmless, 1)
	replicaSet("former", bad, 0)
	replicaSet("crafted", bad, 1)
	// Nothing runs from this one, so it isn't judged, but the Pods that point at it are.
	// The finalizer keeps it, and its controller then leaves its Pods alone.
	podOf := func(name, owner string) {
		r := &appsv1.ReplicaSet{}
		if err := k8s.Get(t.Context(), client.ObjectKey{Namespace: f.namespace, Name: owner}, r); err != nil {
			t.Fatal(err)
		}
		p := &corev1.Pod{Spec: *r.Spec.Template.Spec.DeepCopy()}
		p.ObjectMeta = owned(name, r, appsv1.SchemeGroupVersion.WithKind(replicaSetKind))
		f.create(p)
	}
	replicaSet("deleted", bad, 0)
	deleted := &appsv1.ReplicaSet{Name: "deleted", Namespace: f.namespace}
	const finalizer = "example.com/keep"
	f.update(deleted, func() { deleted.Finalizers = []string{finalizer} })
	if err := k8s.Delete(t.Context(), deleted); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := k8s.Patch(context.Background(), deleted, client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"finalizers":null}}`))); err != nil {
			t.Error(err)
		}
	})
	podOf("behind-former", "former")
	podOf("behind-deleted", "deleted")
	podOf("current-pod", "current")
	podOf("crafted-pod", "crafted") // the ReplicaSet is judged instead
	job := func(name, image string, change func(*batchv1.JobSpec)) {
		j := &batchv1.Job{Spec: batchv1.JobSpec{Template: template(image)}}
		change(&j.Spec)
		j.Spec.Template.Spec.RestartPolicy = corev1.RestartPolicyNever
		j.ObjectMeta = owned(name, cronJob, batchv1.SchemeGroupVersion.WithKind("CronJob"))
		f.create(j)
	}
	job("scheduled", harmless, func(*batchv1.JobSpec) {})
	job("crafted-job", bad, func(*batchv1.JobSpec) {})
	// Kubernetes changes these in Pods, but not in Jobs.
	job("node-job", harmless, func(s *batchv1.JobSpec) { s.Template.Spec.NodeName = bad })
	job("secret-job", harmless, func(s *batchv1.JobSpec) {
		s.Template.Spec.ImagePullSecrets = []corev1.LocalObjectReference{{Name: bad}}
	})
	job("label-job", harmless, func(s *batchv1.JobSpec) { s.Template.Labels = map[string]string{appLabel: bad} })
	job("parallel-job", harmless, func(s *batchv1.JobSpec) { s.Parallelism = new(int32(500)) })

	f.rule("r", "pods", "statefulsets", "persistentvolumeclaims", "deployments", "replicasets", "jobs", "cronjobs")
	// The four owners, four of the claims, a ReplicaSet, five Jobs and two Pods.
	f.runAsking(16, "the owners and what they don't describe")
	results := f.results(f.namespace)
	for _, name := range []string{"crafted", "crafted-job", "node-job", "secret-job", "label-job", "behind-former", "behind-deleted"} {
		if results[name+" r"].Result != resultFail {
			t.Errorf("%s isn't reported", name)
		}
	}
}

// TestMemory audits a page of objects that take twenty times their size in memory. The
// manager's limit is 512 MiB.
func TestMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("it needs a gigabyte")
	}
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(3 << 30)) // of the test
	f := newFixture(t)
	f.rule("r", "configmaps")
	data := map[string]string{}
	for i := range 45_000 {
		data[fmt.Sprintf("k%06d", i)] = ""
	}
	const objects = 50
	slots := make(chan struct{}, 4)
	var creating sync.WaitGroup
	for i := range objects {
		slots <- struct{}{}
		creating.Go(func() {
			defer func() { <-slots }()
			// Not kept, because what is alive decides how much the heap grows.
			if err := k8s.Create(t.Context(), &corev1.ConfigMap{Name: fmt.Sprintf("a-%02d", i), Namespace: f.namespace, Data: data}); err != nil {
				t.Error(err)
			}
		})
	}
	creating.Wait()
	defer func() {
		if err := k8s.DeleteAllOf(context.Background(), &corev1.ConfigMap{}, client.InNamespace(f.namespace)); err != nil {
			t.Error(err)
		}
	}()
	f.configMap("z", bad)
	peak := peakHeap(func() { f.run() })
	t.Logf("%d MiB at most", peak)
	if peak > 200 {
		t.Errorf("the audit took %d MiB", peak)
	}
	f.expect("r", objects+1, 1, objects, 0, policyv1alpha1.ReasonNotJudged)
}

// peakHeap returns how much the heap grows while do runs, in MiB.
func peakHeap(do func()) uint64 {
	goruntime.GC()
	var m goruntime.MemStats
	goruntime.ReadMemStats(&m)
	before := m.HeapAlloc
	stop, done := make(chan struct{}), make(chan uint64)
	go func() {
		peak := before
		for {
			select {
			case <-stop:
				done <- peak
				return
			case <-time.After(5 * time.Millisecond):
				var m goruntime.MemStats
				goruntime.ReadMemStats(&m)
				peak = max(peak, m.HeapAlloc)
			}
		}
	}()
	do()
	close(stop)
	return (<-done - before) >> 20
}
