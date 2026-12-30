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
	rbacv1 "k8s.io/api/rbac/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/match"
	"github.com/vfarcic/dot-policy/internal/served"
)

// moody are judges whose verdict depends on the manifest and on all rules together, as
// that of real ones does. They remember every answer they gave.
//
// What they say depends only on the seed, not on the names of the namespaces or on the
// order of the questions, so that a sequence can be repeated.
type moody struct {
	seed  uint64
	names *strings.Replacer // of namespaces

	mu       sync.Mutex
	step     int
	failing  float64         // the share of requests without an answer
	answered map[string]bool // questions with scores, so a pass is a verdict
	during   func()          // called once, while an object is judged
}

func (m *moody) ID() string { return "moody" }

func questionText(names *strings.Replacer, manifest string, rules []judge.RuleText) string {
	texts := make([]string, 0, len(rules)+1)
	for _, rule := range rules {
		texts = append(texts, rule.Text)
	}
	return strings.Join(append(texts, names.Replace(manifest)), "\n")
}

func hashOf(values ...any) uint32 {
	h := fnv.New32a()
	_, _ = fmt.Fprintln(h, values...)
	return h.Sum32()
}

func violates(question, rule string) bool { return hashOf(question, rule)%3 == 0 }

// fails reports whether there is no answer to a question. The caller holds mu.
func (m *moody) fails(who, question string) bool {
	return float64(hashOf(m.seed, m.step, who, question)%1000) < m.failing*1000
}

func (m *moody) Score(_ context.Context, r judge.ScoreRequest) (judge.ScoreResponse, error) {
	m.mu.Lock()
	during := m.during
	m.during = nil
	m.mu.Unlock()
	if during != nil {
		during()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	question := questionText(m.names, r.Manifest, r.Rules)
	if m.fails("model", question) {
		return judge.ScoreResponse{}, &judge.Error{Reason: judge.ReasonUnavailable, Message: "down"}
	}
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
	if question := questionText(m.names, r.Manifest, r.Rules); m.fails("LLM", question) {
		reason := judge.ReasonRefused
		if hashOf(question)%2 == 0 {
			reason = judge.ReasonTimeout
		}
		return judge.ReviewResponse{}, &judge.Error{Reason: reason, Message: "no"}
	}
	var response judge.ReviewResponse
	for _, rule := range r.Rules {
		response.Reviews = append(response.Reviews, judge.Review{RuleID: rule.ID, Violated: true, Explanation: "It violates it."})
	}
	return response, nil
}

// asks records what would be asked, without remembering an answer.
type asks struct {
	names    *strings.Replacer
	question string
}

func (a *asks) ID() string { return "moody" }
func (a *asks) Score(_ context.Context, r judge.ScoreRequest) (judge.ScoreResponse, error) {
	a.question = questionText(a.names, r.Manifest, r.Rules)
	return judge.ScoreResponse{}, errors.New("only asking")
}
func (a *asks) Review(context.Context, judge.ReviewRequest) (judge.ReviewResponse, error) {
	return judge.ReviewResponse{}, errors.New("not reached")
}

// fullNamespaces is a client that can't write the reports of some namespaces, as if a
// quota was used up.
type fullNamespaces struct {
	client.Client
	full map[string]bool
}

func (c *fullNamespaces) check(object client.Object) error {
	if object.GetObjectKind().GroupVersionKind().Group == reportVersion.Group && c.full[object.GetNamespace()] {
		return apierrors.NewForbidden(schema.GroupResource{Group: reportVersion.Group, Resource: namespacedReports}, object.GetName(), errors.New("exceeded quota"))
	}
	return nil
}

func (c *fullNamespaces) Create(ctx context.Context, object client.Object, options ...client.CreateOption) error {
	if err := c.check(object); err != nil {
		return err
	}
	return c.Client.Create(ctx, object, options...)
}

func (c *fullNamespaces) Update(ctx context.Context, object client.Object, options ...client.UpdateOption) error {
	if err := c.check(object); err != nil {
		return err
	}
	return c.Client.Update(ctx, object, options...)
}

// thing is an object that a generated test changes. Whatever its kind, it has one value.
type thing struct {
	resource  schema.GroupResource
	namespace string
	name      string
}

var (
	roles          = schema.GroupResource{Group: rbacv1.GroupName, Resource: "roles"}
	storageClasses = schema.GroupResource{Group: storagev1.GroupName, Resource: "storageclasses"}
	generatedKinds = []served.Kind{
		configMapKind,
		{GVK: rbacv1.SchemeGroupVersion.WithKind("Role"), Resource: roles, Namespaced: true},
		{GVK: storagev1.SchemeGroupVersion.WithKind("StorageClass"), Resource: storageClasses},
	}
	thingNames = map[schema.GroupResource][]string{
		configMaps: {"cm-0", "cm-1", "cm-2", "cm-3"},
		// The second and the third look for the first one in a field selector.
		roles:          {"role", "role,metadata.name=role", "x,metadata.name!=x", "a:b\\, c"},
		storageClasses: {"class-0", "class-1"},
	}
)

func (o thing) object(value string) client.Object {
	switch o.resource {
	case roles:
		return &rbacv1.Role{Name: o.name, Namespace: o.namespace, Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{value}},
		}}
	case storageClasses:
		return &storagev1.StorageClass{Name: o.name, Labels: map[string]string{"v": value}, Provisioner: "example.com/x"}
	}
	return &corev1.ConfigMap{Name: o.name, Namespace: o.namespace, Data: map[string]string{"v": value}}
}

// world is what a generated test changes.
type world struct {
	*fixture
	seed       uint64
	random     *rand.Rand
	moody      *moody
	client     *fullNamespaces
	namespaces []string
	old        []*policyReport // to be restored
	log        []string
	// moved are objects that changed during the last audit. What it says about them may
	// be about what they were before.
	moved map[thing]bool
	// before is what the last check saw, unless the reports were edited since.
	before map[string]reportResult
}

func (w *world) restartMoody() {
	engine, err := judge.New(judge.Config{DecisionModel: w.moody, LLM: w.moody, CacheSize: -1})
	if err != nil {
		w.Fatal(err)
	}
	w.auditor, err = New(Options{
		Config: w.config, Client: w.client, API: config, Rules: k8s, Discovery: w.auditor.discovery, State: w.state, Engine: engine,
	})
	if err != nil {
		w.Fatal(err)
	}
	w.auditor.now = func() time.Time { return time.Now().Add(w.offset) }
	w.auditor.random = rand.New(rand.NewPCG(w.seed, uint64(len(w.log)))).Uint32
}

func pick[T any](w *world, items []T) T { return items[w.random.IntN(len(items))] }

func (w *world) thing() thing {
	kind := pick(w, generatedKinds)
	o := thing{resource: kind.Resource, name: pick(w, thingNames[kind.Resource])}
	if kind.Namespaced {
		o.namespace = pick(w, w.namespaces)
	}
	return o
}

// violation returns the rule and the namespace of one that the last check saw, if there
// was any. It prefers objects with several results: when only one of them goes, the
// others stay.
func (w *world) violation() (rule, namespace string, ok bool) {
	object := func(r reportResult) string {
		return w.moody.names.Replace(fmt.Sprint(r.Resources[0].Namespace, " ", r.Properties[propertyResource], " ", r.Resources[0].Name))
	}
	results := map[string]int{}
	for _, result := range w.before {
		results[object(result)]++
	}
	var found []reportResult
	most := 0
	for _, result := range w.before {
		if result.Result != resultFail || result.Resources[0].Namespace == "" || results[object(result)] < most {
			continue
		}
		if count := results[object(result)]; count > most {
			most, found = count, nil
		}
		found = append(found, result)
	}
	if len(found) == 0 {
		return "", "", false
	}
	slices.SortFunc(found, func(a, b reportResult) int { // the same order every time
		return strings.Compare(object(a)+" "+a.Policy, object(b)+" "+b.Policy)
	})
	result := pick(w, found)
	return result.Policy, result.Resources[0].Namespace, true
}

func (w *world) must(err error) {
	w.Helper()
	if client.IgnoreNotFound(err) != nil && !apierrors.IsAlreadyExists(err) {
		w.Error(err) // also called while an object is judged
	}
}

func (w *world) put(o thing, value string) {
	if err := k8s.Create(w.Context(), o.object(value)); err != nil {
		w.must(k8s.Update(w.Context(), o.object(value)))
	}
}

func (w *world) reports() (reports []*policyReport) {
	for _, item := range slices.Concat(listReports(w.T, namespacedReport), listReports(w.T, clusterReport)) {
		report := &policyReport{}
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(item.Object, report); err != nil {
			w.Fatal(err)
		}
		reports = append(reports, report)
	}
	slices.SortFunc(reports, func(a, b *policyReport) int {
		return strings.Compare(w.moody.names.Replace(a.Metadata.Namespace+"/"+a.Metadata.Name), w.moody.names.Replace(b.Metadata.Namespace+"/"+b.Metadata.Name))
	})
	return reports
}

func (w *world) audit() {
	w.Helper()
	w.moody.mu.Lock()
	w.moody.step++
	w.moody.mu.Unlock()
	w.log = append(w.log, "audit")
	w.run()
	w.moody.mu.Lock()
	w.moody.during = nil
	w.moody.mu.Unlock()
}

// change does one random thing that users, judges or a restart can do.
func (w *world) change() {
	w.Helper()
	ctx := w.Context()
	o, namespace, value := w.thing(), pick(w, w.namespaces), fmt.Sprint(w.random.IntN(4))
	ruleName := fmt.Sprintf("rule-%d", w.random.IntN(3))
	action := w.random.IntN(28)
	w.log = append(w.log, w.moody.names.Replace(fmt.Sprintf("%d %v=%s %s %s", action, o, value, namespace, ruleName)))
	rule := &policyv1alpha1.Rule{}
	getRule := func() bool { return k8s.Get(ctx, client.ObjectKey{Name: ruleName}, rule) == nil }
	switch action {
	case 0, 1, 2, 3:
		w.put(o, value)
	case 4:
		w.must(k8s.Delete(ctx, o.object(value)))
	case 5, 6:
		text := fmt.Sprintf("Text %d.", w.random.IntN(2))
		var exclude []string
		if w.random.IntN(2) == 0 {
			exclude = []string{namespace}
		}
		if !getRule() {
			rule = w.rule(ruleName, "configmaps", "roles", "storageclasses")
		}
		if w.random.IntN(3) == 0 {
			rule.Spec.Match.Resources = []string{pick(w, generatedKinds).Resource.Resource}
		}
		rule.Spec.Rule, rule.Spec.Match.Namespaces.Exclude = ruleName+": "+text, exclude
		w.must(k8s.Update(ctx, rule))
	case 7:
		w.must(k8s.Delete(ctx, &policyv1alpha1.Rule{Name: ruleName}))
	case 8, 9:
		w.moody.failing = pick(w, []float64{0, 0.3, 1})
	case 10:
		w.config.MaxJudgments, w.config.MaxPerDay = 1+w.random.IntN(10), pick(w, []int{5, 1000})
		w.restartMoody()
	case 11, 12:
		w.offset += time.Duration(w.random.IntN(26)) * time.Hour
	case 13:
		if o.namespace == "" {
			return
		}
		exemption := &policyv1alpha1.Exemption{Name: "e", Namespace: o.namespace, Spec: policyv1alpha1.ExemptionSpec{
			Rules: []string{ruleName}, Resources: []policyv1alpha1.ExemptedResource{{APIGroup: o.resource.Group, Resource: o.resource.Resource, Name: o.name}}, Reason: "r",
		}}
		if err := k8s.Create(ctx, exemption); err != nil {
			w.must(k8s.Delete(ctx, exemption))
		}
	case 14, 15: // a rule is narrowed while the judges aren't asked, and then restored
		if rule, in, ok := w.violation(); ok { // so that there is something to lose
			ruleName, namespace = rule, in
		}
		if !getRule() {
			return
		}
		exclude := rule.Spec.Match.Namespaces.Exclude
		w.pause()
		w.update(rule, func() { rule.Spec.Match.Namespaces.Exclude = []string{namespace} })
		w.audit()
		w.check()
		w.update(rule, func() { rule.Spec.Match.Namespaces.Exclude = exclude })
		w.restartMoody()
	case 16, 17: // an object changes or disappears while others are judged
		remove := w.random.IntN(3) == 0
		w.moody.during = func() {
			w.moved[o] = true
			if remove {
				w.must(k8s.Delete(ctx, o.object(value)))
			} else {
				w.put(o, value)
			}
		}
	case 18: // a rule changes while objects are judged, which interrupts the audit
		if !getRule() {
			return
		}
		w.moody.during = func() {
			if getRule() { // its status has changed
				rule.Spec.Rule = ruleName + ": Text " + value + "."
				w.must(k8s.Update(ctx, rule))
			}
		}
		w.audit()
	case 19: // the reports of a namespace can't be written for some time
		if w.random.IntN(3) == 0 {
			namespace = "" // cluster-scoped objects
		}
		w.client.full[namespace] = !w.client.full[namespace]
	case 20: // the Secret is lost
		if w.random.IntN(3) == 0 {
			w.state = NewState(nil, client.ObjectKey{})
			w.restartMoody()
			w.before = nil
		}
	default:
		w.before = nil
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
			if old.Kind == report.Kind && old.Metadata.Namespace == report.Metadata.Namespace && old.Metadata.Name == report.Metadata.Name {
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
		annotation := fmt.Sprintf(`{"seal":"00112233445566778899aabbccddeeff","marks":{"configmaps":%[1]q,"roles.rbac.authorization.k8s.io":%[1]q}}`,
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
		namespace := report.Metadata.Namespace
		passes[namespace] += report.Summary.Pass
		for _, result := range report.Results {
			key := resultKey(thing{schema.ParseGroupResource(result.Properties[propertyResource]), namespace, result.Resources[0].Name}, result.Policy)
			if _, ok := results[key]; ok && !w.client.full[namespace] {
				w.Fatalf("%s is reported twice", key)
			}
			results[key] = result
		}
	}
	return passes, results
}

func resultKey(o thing, rule string) string { return fmt.Sprintf("%v %s", o, rule) }

// expectation is what audit has to show.
type expectation struct {
	complies  map[string]int64 // by namespace: passes that a judge gave
	covered   map[string]int32 // by rule, as the others
	loose     map[string]int32 // how much covered may differ
	unknown   map[string]int32 // neither judged to comply nor reported
	unwritten map[string]int32 // the same, where reports can't be written
	wrong     []string
}

func (w *world) covers(rule *policyv1alpha1.Rule, k served.Kind, namespace string) bool {
	return match.Covers(rule.Spec.Match, k.In(namespace), w.config.ExcludedNamespaces)
}

// expect finds out what audit has to show.
func (w *world) expect(rules []*policyv1alpha1.Rule, results map[string]reportResult) *expectation {
	w.Helper()
	exemptions, err := w.auditor.listExemptions(w.Context())
	if err != nil {
		w.Fatal(err)
	}
	index := match.NewExemptions(exemptions)
	asked := &asks{names: w.moody.names}
	asker, err := judge.New(judge.Config{DecisionModel: asked, LLM: asked, CacheSize: -1})
	if err != nil {
		w.Fatal(err)
	}
	e := &expectation{
		complies: map[string]int64{}, covered: map[string]int32{}, loose: map[string]int32{}, unknown: map[string]int32{}, unwritten: map[string]int32{},
	}
	for _, k := range generatedKinds {
		for o := range w.moved {
			for _, rule := range rules {
				if o.resource == k.Resource && w.covers(rule, k, o.namespace) {
					e.loose[rule.Name]++
					e.complies[o.namespace]++
				}
			}
		}
		list := &unstructured.UnstructuredList{}
		list.SetGroupVersionKind(k.GVK.GroupVersion().WithKind(k.GVK.Kind + "List"))
		if err := k8s.List(w.Context(), list); err != nil {
			w.Fatal(err)
		}
		for i := range list.Items {
			object := &list.Items[i]
			o := thing{k.Resource, object.GetNamespace(), object.GetName()}
			input := judge.Input{Object: object.Object}
			for _, rule := range rules {
				if !w.covers(rule, k, o.namespace) {
					continue
				}
				e.covered[rule.Name]++
				if len(index.Find([]*policyv1alpha1.Rule{rule}, k.In(o.namespace), o.name, w.auditor.now())) == 0 {
					input.Rules = append(input.Rules, judge.RuleFrom(rule))
				}
			}
			if len(input.Rules) == 0 || w.moved[o] {
				continue
			}
			if _, err := asker.Judge(w.Context(), input); err != nil {
				w.Fatal(err)
			}
			for _, rule := range input.Rules {
				w.compare(e, o, rule, asked.question, results)
			}
		}
	}
	return e
}

// compare checks what is shown about an object and a rule.
func (w *world) compare(e *expectation, o thing, rule judge.Rule, question string, results map[string]reportResult) {
	key := resultKey(o, rule.Name)
	result, reported := results[key]
	full := w.client.full[o.namespace] // then the reports are old
	switch {
	case w.moody.answered[question] && !violates(question, rule.Text):
		e.complies[o.namespace]++
		if reported && !full && result.Result == resultFail && result.Properties[propertyOutdated] == "" {
			e.wrong = append(e.wrong, "a violation that is none: "+key)
		}
	case full && reported && result.Result == resultFail: // written before
	case full:
		e.unwritten[rule.Name]++ // so the status may not say that all is well
	case !reported:
		e.unknown[rule.Name]++ // so it has to be pending
	}
	if w.before[key].Result == resultFail && !full && reported && result.Properties[propertyOutcome] == string(judge.CouldNotJudge) {
		e.wrong = append(e.wrong, "a failure replaced a violation: "+key)
	}
}

// check compares what audit shows with the answers that the judges really gave.
func (w *world) check() {
	w.Helper()
	rules, err := w.auditor.listRules(w.Context())
	if err != nil {
		w.Fatal(err)
	}
	passes, results := w.shown()
	e := w.expect(rules, results)
	for _, rule := range rules {
		status, name := rule.Status, rule.Name
		off := *status.Covered - e.covered[name]
		if off > e.loose[name] || -off > e.loose[name] || *status.Pending < e.unknown[name] ||
			e.unknown[name]+e.unwritten[name] > 0 && status.Conditions[0].Status != metav1.ConditionFalse {
			e.wrong = append(e.wrong, fmt.Sprintf("%s covers %d objects, %d are neither judged to comply nor reported, %d more can't be, but the status is %s: %s",
				name, e.covered[name], e.unknown[name], e.unwritten[name], status.Conditions[0].Reason, status.Conditions[0].Message))
		}
	}
	for namespace, pass := range passes {
		if pass > e.complies[namespace] && !w.client.full[namespace] {
			e.wrong = append(e.wrong, fmt.Sprintf("the reports in %q count %d passes, but only %d were judged", namespace, pass, e.complies[namespace]))
		}
	}
	if len(e.wrong) > 0 {
		w.Fatalf("%s\nafter:\n%s", strings.Join(e.wrong, "\n"), strings.Join(w.log, "\n"))
	}
	w.before = results
	clear(w.moved)
}

var (
	seeds     = flag.Uint64("seeds", 16, "random sequences in TestGenerated")
	firstSeed = flag.Uint64("first-seed", 0, "seed of the first sequence in TestGenerated")
)

// TestGenerated does random things and checks after every audit that whatever is shown
// as compliant was judged so. After a change of how audit remembers verdicts, run it
// with more sequences, as docs/development.md explains.
func TestGenerated(t *testing.T) {
	for seed := *firstSeed; seed < *firstSeed+*seeds; seed++ {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			f := newFixture(t)
			w := &world{
				fixture: f, seed: seed, random: rand.New(rand.NewPCG(seed, 1)), moved: map[thing]bool{},
				client: &fullNamespaces{k8s, map[string]bool{}}, namespaces: []string{f.namespace, f.otherNamespace("generated")},
			}
			w.moody = &moody{seed: seed, answered: map[string]bool{}, names: strings.NewReplacer(w.namespaces[0], "ns-0", w.namespaces[1], "ns-1")}
			if seed%4 != 3 { // with more, the order of the answers differs each time
				w.config.Concurrency = 1
			}
			t.Cleanup(func() {
				ctx := context.Background()
				errs := []error{k8s.DeleteAllOf(ctx, &storagev1.StorageClass{})}
				for _, namespace := range w.namespaces {
					for _, kind := range []client.Object{&corev1.ConfigMap{}, &rbacv1.Role{}, &policyv1alpha1.Exemption{}} {
						errs = append(errs, k8s.DeleteAllOf(ctx, kind, client.InNamespace(namespace)))
					}
				}
				if err := errors.Join(errs...); err != nil {
					t.Error(err)
				}
			})
			w.restartMoody()
			for i := range 3 {
				w.rule(fmt.Sprintf("rule-%d", i), "configmaps", "roles", "storageclasses")
			}
			for range 8 {
				w.put(w.thing(), "0")
			}
			for range 30 {
				for range 1 + w.random.IntN(4) {
					w.change()
				}
				w.audit()
				// It may have been interrupted, and then says nothing about the new rules.
				if rules, err := w.auditor.listRules(t.Context()); err != nil {
					t.Fatal(err)
				} else if slices.ContainsFunc(rules, func(rule *policyv1alpha1.Rule) bool { return rule.Status.ObservedGeneration != rule.Generation }) {
					w.audit()
				}
				w.check()
			}
			// Without trouble, everything is judged in the end.
			w.moody.failing = 0
			clear(w.client.full)
			w.config.MaxJudgments, w.config.MaxPerDay = 1000, 1000
			w.restartMoody()
			w.offset += 2 * day
			w.audit()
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
