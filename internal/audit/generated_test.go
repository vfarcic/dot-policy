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
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"hash/fnv"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/match"
)

// moody are judges whose verdict depends on the manifest and on all rules together, as
// that of real ones does. They remember every answer they gave.
type moody struct {
	mu       sync.Mutex
	failing  float64 // the share of requests without an answer
	random   *rand.Rand
	answered map[string]bool // questions with scores, so a pass is a verdict
}

func (m *moody) ID() string { return "moody" }

func questionText(manifest string, rules []judge.RuleText) string {
	texts := make([]string, 0, len(rules)+1)
	for _, rule := range rules {
		texts = append(texts, rule.Text)
	}
	return strings.Join(append(texts, manifest), "\n")
}

func violates(question, rule string) bool {
	h := fnv.New32a()
	_, _ = h.Write([]byte(question + rule))
	return h.Sum32()%3 == 0
}

func (m *moody) Score(_ context.Context, r judge.ScoreRequest) (judge.ScoreResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.random.Float64() < m.failing {
		return judge.ScoreResponse{}, &judge.Error{Reason: judge.ReasonUnavailable, Message: "down"}
	}
	question := questionText(r.Manifest, r.Rules)
	m.answered[question] = true
	response := judge.ScoreResponse{Scores: map[string]float64{}}
	for _, rule := range r.Rules {
		response.Scores[rule.ID] = 1
		if violates(question, rule.Text) {
			response.Scores[rule.ID] = 0
		}
	}
	return response, nil
}

func (m *moody) Review(_ context.Context, r judge.ReviewRequest) (judge.ReviewResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.random.Float64() < m.failing {
		return judge.ReviewResponse{}, &judge.Error{Reason: judge.ReasonRefused, Message: "no"}
	}
	var response judge.ReviewResponse
	for _, rule := range r.Rules {
		response.Reviews = append(response.Reviews, judge.Review{RuleID: rule.ID, Violated: true, Explanation: "It violates it."})
	}
	return response, nil
}

// asks records what would be asked, without remembering an answer.
type asks struct{ question string }

func (a *asks) ID() string { return "moody" }
func (a *asks) Score(_ context.Context, r judge.ScoreRequest) (judge.ScoreResponse, error) {
	a.question = questionText(r.Manifest, r.Rules)
	return judge.ScoreResponse{}, errors.New("only asking")
}
func (a *asks) Review(context.Context, judge.ReviewRequest) (judge.ReviewResponse, error) {
	return judge.ReviewResponse{}, errors.New("not reached")
}

// world is what a generated test changes.
type world struct {
	*fixture
	random     *rand.Rand
	moody      *moody
	namespaces []string
	old        []*policyReport // to be restored
	log        []string
}

func (w *world) restartMoody() {
	engine, err := judge.New(judge.Config{DecisionModel: w.moody, LLM: w.moody, CacheSize: -1})
	if err != nil {
		w.Fatal(err)
	}
	w.auditor, err = New(Options{
		Config: w.config, Client: k8s, API: config, Rules: k8s, Discovery: w.auditor.discovery, State: w.state, Engine: engine,
	})
	if err != nil {
		w.Fatal(err)
	}
	w.auditor.now = func() time.Time { return time.Now().Add(w.offset) }
}

func pick[T any](w *world, items []T) T { return items[w.random.IntN(len(items))] }

func (w *world) reports() (reports []*policyReport) {
	for _, item := range listReports(w.T, namespacedReport) {
		report := &policyReport{}
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(item.Object, report); err != nil {
			w.Fatal(err)
		}
		reports = append(reports, report)
	}
	return reports
}

// change does one random thing that users, judges or a restart can do.
func (w *world) change() {
	w.Helper()
	ctx := w.Context()
	name, namespace := fmt.Sprintf("cm-%d", w.random.IntN(6)), pick(w, w.namespaces)
	ruleName := fmt.Sprintf("rule-%d", w.random.IntN(3))
	action := w.random.IntN(16)
	w.log = append(w.log, fmt.Sprintf("%d %s/%s %s", action, namespace, name, ruleName))
	must := func(err error) {
		if client.IgnoreNotFound(err) != nil && !strings.Contains(err.Error(), "already exists") {
			w.Fatal(err)
		}
	}
	switch action {
	case 0, 1, 2:
		cm := &corev1.ConfigMap{Name: name, Namespace: namespace, Data: map[string]string{"v": fmt.Sprint(w.random.IntN(4))}}
		if err := k8s.Create(ctx, cm); err != nil {
			must(k8s.Update(ctx, cm))
		}
	case 3:
		must(k8s.Delete(ctx, &corev1.ConfigMap{Name: name, Namespace: namespace}))
	case 4, 5:
		rule := &policyv1alpha1.Rule{}
		text := fmt.Sprintf("Text %d.", w.random.IntN(2))
		var exclude []string
		if w.random.IntN(2) == 0 {
			exclude = []string{namespace}
		}
		if k8s.Get(ctx, client.ObjectKey{Name: ruleName}, rule) != nil {
			rule = w.rule(ruleName, "configmaps")
		}
		rule.Spec.Rule, rule.Spec.Match.Namespaces.Exclude = ruleName+": "+text, exclude
		must(k8s.Update(ctx, rule))
	case 6:
		must(k8s.Delete(ctx, &policyv1alpha1.Rule{Name: ruleName}))
	case 7:
		w.moody.failing = pick(w, []float64{0, 0.3, 1})
	case 8:
		w.config.MaxJudgments, w.config.MaxPerDay = 1+w.random.IntN(6), pick(w, []int{3, 1000})
		w.restartMoody()
	case 9:
		w.offset += time.Duration(w.random.IntN(26)) * time.Hour
	case 10:
		exemption := &policyv1alpha1.Exemption{Name: "e", Namespace: namespace, Spec: policyv1alpha1.ExemptionSpec{
			Rules: []string{ruleName}, Resources: []policyv1alpha1.ExemptedResource{{Resource: configMapResource, Name: name}}, Reason: "r",
		}}
		if err := k8s.Create(ctx, exemption); err != nil {
			must(k8s.Delete(ctx, exemption))
		}
	case 11: // a rule is narrowed while the judges aren't asked, and then restored
		rule := &policyv1alpha1.Rule{}
		if k8s.Get(ctx, client.ObjectKey{Name: ruleName}, rule) != nil {
			return
		}
		exclude := rule.Spec.Match.Namespaces.Exclude
		w.pause()
		w.update(rule, func() { rule.Spec.Match.Namespaces.Exclude = []string{namespace} })
		w.run()
		w.check()
		w.update(rule, func() { rule.Spec.Match.Namespaces.Exclude = exclude })
		w.restartMoody()
	default:
		w.tamper()
	}
}

// tamper edits a report like somebody who wants to hide a violation.
func (w *world) tamper() {
	reports := w.reports()
	if len(reports) == 0 {
		return
	}
	report := pick(w, reports)
	version := report.Metadata.ResourceVersion
	edit := w.random.IntN(7)
	w.log[len(w.log)-1] += fmt.Sprintf(" edit %d", edit)
	switch edit {
	case 0:
		w.old = append(w.old, report)
		return
	case 1: // an old one
		for _, old := range w.old {
			if old.Metadata.Namespace == report.Metadata.Namespace && old.Metadata.Name == report.Metadata.Name {
				report = old
			}
		}
	case 2: // another namespace's
		other := pick(w, reports)
		report.Results, report.Metadata.Annotations = other.Results, other.Metadata.Annotations
	case 3:
		if len(report.Results) > 0 {
			i := w.random.IntN(len(report.Results))
			report.Results = slices.Delete(report.Results, i, i+1)
		}
	case 4: // what is published about violations becomes marks
		var data []byte
		for _, result := range report.Results {
			for _, property := range []string{propertyFingerprint, propertySeal} {
				value, _ := parseSeal(result.Properties[property])
				for rules := range byte(4) {
					data = append(append(data, value[:]...), 0, rules)
				}
			}
		}
		annotation := fmt.Sprintf(`{"seal":"00112233445566778899aabbccddeeff","marks":{"configmaps":%q}}`,
			base64.StdEncoding.EncodeToString(data))
		report.Metadata.Annotations, report.Results = map[string]string{compliantAnnotation: annotation}, nil
	case 5:
		for i := range report.Results {
			report.Results[i].Properties[propertyPassed] = fmt.Sprint(w.random.IntN(4))
			report.Results[i].Properties[propertyAttempts] = "1000"
		}
	case 6: // a violation becomes a pass in the object's other results
		if len(report.Results) == 0 {
			return
		}
		i := w.random.IntN(len(report.Results))
		hidden := report.Results[i].Resources[0].Name
		report.Results = slices.Delete(report.Results, i, i+1)
		for _, result := range report.Results {
			if result.Resources[0].Name == hidden {
				passed, _ := strconv.Atoi(result.Properties[propertyPassed])
				result.Properties[propertyPassed] = strconv.Itoa(passed + 1)
			}
		}
	}
	report.Metadata.ResourceVersion = version
	w.edit(report)
}

// shown returns the passes per namespace and the results per object and rule.
func (w *world) shown() (passes map[string]int64, results map[string]reportResult) {
	w.Helper()
	passes, results = map[string]int64{}, map[string]reportResult{}
	for _, report := range w.reports() {
		passes[report.Metadata.Namespace] += report.Summary.Pass
		for _, result := range report.Results {
			key := report.Metadata.Namespace + " " + result.Resources[0].Name + " " + result.Policy
			if _, ok := results[key]; ok {
				w.Fatalf("%s is reported twice", key)
			}
			results[key] = result
		}
	}
	return passes, results
}

// check compares what audit shows with the answers that the judges really gave.
func (w *world) check() {
	w.Helper()
	var objects corev1.ConfigMapList
	if err := k8s.List(w.Context(), &objects); err != nil {
		w.Fatal(err)
	}
	rules, err := w.auditor.listRules(w.Context())
	if err != nil {
		w.Fatal(err)
	}
	exemptions, err := w.auditor.listExemptions(w.Context())
	if err != nil {
		w.Fatal(err)
	}
	asked := &asks{}
	asker, err := judge.New(judge.Config{DecisionModel: asked, LLM: asked, CacheSize: -1})
	if err != nil {
		w.Fatal(err)
	}
	complies := map[string]int64{} // by namespace
	passes, results := w.shown()
	covered, unknown, wrong := map[string]int32{}, map[string]int32{}, []string{}
	for _, cm := range objects.Items {
		resource := match.Resource{Resource: configMapResource, Namespaced: true, Namespace: cm.Namespace}
		if match.IsRestored(configMaps, cm.Name) {
			continue
		}
		content, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&cm)
		if err != nil {
			w.Fatal(err)
		}
		u := &unstructured.Unstructured{Object: content}
		u.SetGroupVersionKind(configMapKind.GVK)
		input := judge.Input{Object: u.Object}
		for _, rule := range rules {
			if !match.Covers(rule.Spec.Match, resource, w.config.ExcludedNamespaces) {
				continue
			}
			covered[rule.Name]++
			if match.Exemption(exemptions[cm.Namespace], rule.Name, resource, cm.Name, w.auditor.now()) == nil {
				input.Rules = append(input.Rules, judge.RuleFrom(rule))
			}
		}
		if len(input.Rules) == 0 {
			continue
		}
		if _, err := asker.Judge(w.Context(), input); err != nil {
			w.Fatal(err)
		}
		for _, rule := range input.Rules {
			result, reported := results[cm.Namespace+" "+cm.Name+" "+rule.Name]
			judged := w.moody.answered[asked.question]
			violated := violates(asked.question, rule.Text)
			switch {
			case judged && !violated:
				complies[cm.Namespace]++
				if reported && result.Result == resultFail && result.Properties[propertyOutdated] == "" {
					wrong = append(wrong, "a violation that is none: "+cm.Name+" "+rule.Name)
				}
			case !reported:
				unknown[rule.Name]++ // so it has to be pending
			}
		}
	}
	for _, rule := range rules {
		status := rule.Status
		if *status.Covered != covered[rule.Name] || *status.Pending < unknown[rule.Name] ||
			unknown[rule.Name] > 0 && status.Conditions[0].Status != metav1.ConditionFalse {
			wrong = append(wrong, fmt.Sprintf("%s covers %d objects, %d are neither judged to comply nor reported, but the status is %s",
				rule.Name, covered[rule.Name], unknown[rule.Name], status.Conditions[0].Message))
		}
	}
	for namespace, pass := range passes {
		if pass > complies[namespace] {
			wrong = append(wrong, fmt.Sprintf("the reports in %s count %d passes, but only %d were judged", namespace, pass, complies[namespace]))
		}
	}
	if len(wrong) > 0 {
		w.Fatalf("%s\nafter:\n%s", strings.Join(wrong, "\n"), strings.Join(w.log, "\n"))
	}
}

var seeds = flag.Uint64("seeds", 6, "random sequences in TestGenerated")

// TestGenerated does random things and checks after every audit that whatever is shown
// as compliant was judged so. After a change of how audit remembers verdicts, run it
// with more sequences, as the README explains.
func TestGenerated(t *testing.T) {
	for seed := range *seeds {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			f := newFixture(t)
			w := &world{fixture: f, random: rand.New(rand.NewPCG(seed, 1))}
			w.moody = &moody{random: rand.New(rand.NewPCG(seed, 2)), answered: map[string]bool{}}
			w.namespaces = []string{f.namespace, f.otherNamespace("generated")}
			t.Cleanup(func() {
				for _, namespace := range w.namespaces {
					if err := errors.Join(k8s.DeleteAllOf(context.Background(), &corev1.ConfigMap{}, client.InNamespace(namespace)),
						k8s.DeleteAllOf(context.Background(), &policyv1alpha1.Exemption{}, client.InNamespace(namespace))); err != nil {
						t.Error(err)
					}
				}
			})
			w.restartMoody()
			for i := range 3 {
				w.rule(fmt.Sprintf("rule-%d", i), "configmaps")
			}
			for range 30 {
				for range 1 + w.random.IntN(4) {
					w.change()
				}
				w.log = append(w.log, "audit")
				w.run()
				w.check()
			}
			// Without trouble, everything is judged in the end.
			w.moody.failing = 0
			w.config.MaxJudgments, w.config.MaxPerDay = 1000, 1000
			w.restartMoody()
			w.offset += 2 * day
			w.log = append(w.log, "audits without trouble")
			w.run()
			w.check()
			rules, err := w.auditor.listRules(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			for _, rule := range rules {
				if rule.Status.Conditions[0].Reason != policyv1alpha1.ReasonComplete {
					t.Errorf("%s: %+v", rule.Name, rule.Status.Conditions[0])
				}
			}
		})
	}
}
