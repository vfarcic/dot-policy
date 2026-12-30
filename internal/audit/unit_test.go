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
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/match"
	"github.com/vfarcic/dot-policy/internal/served"
)

var configMaps = schema.GroupResource{Resource: configMapResource}

// TestReportSizes checks that no report exceeds what the API server accepts, and that
// nothing is lost when they are read back.
func TestReportSizes(t *testing.T) {
	n := newNamespaceReports(seals{[]byte("k")}, "ns")
	number := func(i int) (s seal) {
		copy(s[:], fmt.Sprintf("%04d%012d", i%7919, i))
		return s
	}
	for i := range 20_000 {
		n.addCompliant(configMaps, number(i), compliant{rules: 3})
	}
	for i := range 3000 { // many kinds with one object each
		n.addCompliant(schema.GroupResource{Group: strings.Repeat("g", 200), Resource: fmt.Sprintf("r%d", i)}, number(i), compliant{rules: 1})
	}
	for i := range 1500 {
		n.findings[objectKey{configMaps, fmt.Sprintf("cm-%d", i)}] = &record{
			question: number(i), apiVersion: "v1", kind: configMapKind.GVK.Kind, uid: "u", passed: 1, attempts: 2, redacted: "a, b",
			findings: []finding{
				{rule: "a", severity: "high", mode: "Audit", outcome: judge.Violated, message: strings.Repeat("\u754c", 1000), seconds: 5},
				{rule: "b", severity: "low", mode: "Enforce", outcome: judge.CouldNotJudge, reason: "Timeout", message: "m", seconds: 6},
				{rule: "c", severity: "low", mode: "Audit", outcome: judge.Violated, reason: "Timeout", message: "m", seconds: 6, retried: 7},
			},
		}
	}
	reports, err := n.render(false)
	if err != nil {
		t.Fatal(err)
	}
	back := newContents(n.seals, "ns")
	var pass int64
	names := map[string]bool{}
	for _, report := range reports {
		encoded, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		if annotation := len(report.Metadata.Annotations[compliantAnnotation]); len(encoded) > 1_200_000 || annotation > 250_000 {
			t.Errorf("%s has %d bytes, %d in the annotation", report.Metadata.Name, len(encoded), annotation)
		}
		if _, ok := indexOf(report.Metadata.Name); !ok {
			t.Errorf("%s wouldn't be read", report.Metadata.Name)
		}
		names[report.Metadata.Name] = true
		pass += report.Summary.Pass
		back.read(report)
	}
	if len(names) != len(reports) || pass != 20_000*3+3000+1500 {
		t.Errorf("%d reports, %d names, %d passes", len(reports), len(names), pass)
	}
	if !reflect.DeepEqual(n.contents, back) {
		t.Error("what was read differs from what was written")
	}
	if again, _, _ := back.reports(n.count, false); !reflect.DeepEqual(again, reports) {
		t.Error("the same contents give other reports")
	}
}

// TestOneChangeOneReport checks that a new violation doesn't rewrite the others.
func TestOneChangeOneReport(t *testing.T) {
	n := newNamespaceReports(seals{[]byte("k")}, "ns")
	add := func(name string) {
		n.findings[objectKey{configMaps, name}] = &record{question: seal{1}, findings: []finding{
			{rule: "r", outcome: judge.Violated, message: strings.Repeat("x", 400)},
		}}
	}
	sums := func() (all [][32]byte) {
		reports, err := n.render(false)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range reports {
			sum, err := r.checksum()
			if err != nil {
				t.Fatal(err)
			}
			all = append(all, sum)
		}
		return all
	}
	for i := range 20_000 {
		add(fmt.Sprintf("cm-%05d", i))
	}
	before := sums()
	add("a-first")
	changed := 0
	for i, sum := range sums() {
		if sum != before[i] {
			changed++
		}
	}
	if len(before) < 8 || changed != 1 {
		t.Errorf("%d of %d reports changed", changed, len(before))
	}
}

// newRun returns a run without a cluster.
func newRun(rules ...*policyv1alpha1.Rule) *run {
	return &run{
		Auditor: &Auditor{config: Config{Interval: time.Hour}, now: time.Now, waiting: waiting{}}, seals: seals{[]byte("k")}, rules: rules,
		waiting: waiting{}, namespaces: map[string]*namespaceReports{},
		kept: map[schema.GroupResource]bool{}, keptMarks: map[marksOf]bool{}, unreadable: map[schema.GroupResource]string{},
		covered: map[string]int32{}, exempted: map[string]int32{}, pending: map[string]int32{}, unlisted: map[string]int32{},
		unlistedExempt: map[string]int32{}, skipTexts: map[*policyv1alpha1.Exemption]skipTexts{},
	}
}

func (r *run) subject(namespace, name string) *subject {
	return &subject{
		run: r, kind: configMapKind, key: objectKey{configMaps, name}, reports: r.reportsOf(namespace), tally: &tally{rules: r.rules},
	}
}

// TestUnsentObjects checks that objects that can't be sent to the judges don't fill the
// memory, and that they are all counted. They cost nothing, so no other limit applies.
func TestUnsentObjects(t *testing.T) {
	rules := make([]*policyv1alpha1.Rule, 20)
	for i := range rules {
		rules[i] = &policyv1alpha1.Rule{Name: fmt.Sprint("rule-", i)}
	}
	r := newRun(rules...)
	const namespaces, objects = 25, 400
	tooBig := judge.Result{}
	for _, rule := range rules {
		tooBig.Verdicts = append(tooBig.Verdicts, judge.Verdict{Rule: rule.Name, Outcome: judge.ManifestTooBig, Explanation: strings.Repeat("x", 100)})
	}
	last := r.subject("ns-0", fmt.Sprint("cm-", objects-1)) // it had a violation
	last.reports.findings[last.key] = &record{findings: []finding{{rule: "rule-0", outcome: judge.Violated}}}
	for i := range namespaces {
		for j := range objects {
			r.subject(fmt.Sprint("ns-", i), fmt.Sprint("cm-", j)).unsendable(tooBig)
		}
	}
	all, counted := 0, int(r.unlisted["rule-0"])
	for name, n := range r.namespaces {
		results := 0
		for _, record := range n.findings {
			results += len(record.findings)
			counted++ // one is about rule-0
		}
		if all += results; results > maxFreeInNamespace {
			t.Errorf("%s has %d results", name, results)
		}
	}
	if all != maxFree || counted != namespaces*objects {
		t.Errorf("%d results; %d objects are counted, want %d", all, counted, namespaces*objects)
	}
	status := policyv1alpha1.RuleStatus{Covered: new(int32(1)), Violations: new(int32(0)), Exempted: new(int32(0)), Pending: new(int32(0)), NotJudged: new(int32(counted))}
	if reason, message := r.outcome("rule-0", status); reason != policyv1alpha1.ReasonNotJudged || !strings.Contains(message, "aren't in the reports") {
		t.Errorf("%s: %s", reason, message)
	}
}

// again returns the next audit, which knows what this one stored.
func (r *run) again() *run {
	next := newRun(r.rules...)
	next.exemptions = r.exemptions
	for name, n := range r.namespaces {
		next.namespaces[name] = newNamespaceReports(r.seals, name)
		next.namespaces[name].contents = n.contents
		for _, record := range n.findings {
			record.seen = false
		}
		for _, object := range n.skipped {
			object.seen = false
		}
	}
	return next
}

// TestUnsentAgain checks that results about objects that couldn't be prepared don't add up
// from audit to audit, and that violations, which cost something, stay.
func TestUnsentAgain(t *testing.T) {
	rules := make([]*policyv1alpha1.Rule, 20)
	for i := range rules {
		rules[i] = &policyv1alpha1.Rule{Name: fmt.Sprint("rule-", i)}
	}
	r := newRun(rules...)
	const objects = 400
	last := r.subject("ns", fmt.Sprint("cm-", objects-1))
	last.reports.findings[last.key] = &record{question: seal{1}, findings: []finding{{rule: "rule-0", outcome: judge.Violated}}}
	for audit := range 4 {
		for i := range objects {
			r.subject("ns", fmt.Sprint("cm-", i)).failed("the schema can't be read")
		}
		r.prune()
		results := 0
		for _, record := range r.reportsOf("ns").findings {
			results += len(record.findings)
		}
		// One object is pending, because there is an answer about it.
		listed, counted := (results-1)/len(rules), int(r.unlisted["rule-0"])
		if results != maxFreeInNamespace+1 || listed+counted != objects-1 || r.pendingObjects != 1 {
			t.Errorf("audit %d: %d results, %d objects are only counted and %d pending", audit, results, counted, r.pendingObjects)
		}
		r = r.again()
	}
}

// TestExemptedObjects checks that exempted objects don't fill the memory, and that they are
// all counted, also those that are looked at twice because other rules cover them.
func TestExemptedObjects(t *testing.T) {
	rules := make([]*policyv1alpha1.Rule, 20)
	for i := range rules {
		rules[i] = &policyv1alpha1.Rule{Name: fmt.Sprint("rule-", i)}
	}
	exemption := &policyv1alpha1.Exemption{Name: "e", Spec: policyv1alpha1.ExemptionSpec{Reason: strings.Repeat("x", 1000)}}
	all := make([]exempted, 0, len(rules))
	for _, rule := range rules {
		all = append(all, exempted{rule, exemption})
	}
	const namespaces, objects = 25, 400
	r := newRun(rules...)
	for audit := range 2 {
		look := func(namespace, name string) candidate {
			s := r.subject(namespace, name)
			s.tally = &tally{exempted: all}
			s.exempt()
			r.count(s.tally, 1)
			return candidate{kind: configMapKind, namespace: namespace, name: name, tally: s.tally}
		}
		for i := range namespaces {
			for j := range objects {
				c := look(fmt.Sprint("ns-", i), fmt.Sprint("cm-", j))
				if j%100 == 0 { // both of those with and those without results
					r.count(c.tally, -1)
					r.unlook(c)
					look(c.namespace, c.name)
				}
			}
		}
		r.prune()
		results := 0
		texts := map[*byte]bool{}
		for name, n := range r.namespaces {
			inNamespace := 0
			for _, object := range n.skipped {
				inNamespace += len(object.rules)
				for _, skip := range object.rules {
					texts[unsafe.StringData(skip.message)] = true
				}
			}
			if inNamespace > maxFreeInNamespace || inNamespace != n.exempt {
				t.Errorf("audit %d: %s has %d results, %d are counted", audit, name, inNamespace, n.exempt)
			}
			results += inNamespace
		}
		exempt, unlisted := int(r.exempted["rule-0"]), int(r.unlistedExempt["rule-0"])
		if results != maxFree || exempt != namespaces*objects || results/len(rules)+unlisted != exempt {
			t.Errorf("audit %d: %d results; %d of %d objects aren't listed", audit, results, unlisted, exempt)
		}
		if len(texts) != 1 {
			t.Errorf("the reason is in memory %d times", len(texts))
		}
		r.subject("ns-0", "failed").failed("m") // exemptions leave room for failures
		if r.unsent != len(rules) {
			t.Error("there is no room for a failure")
		}
		status := policyv1alpha1.RuleStatus{Covered: new(int32(exempt)), Violations: new(int32(0)), Exempted: new(int32(exempt)), Pending: new(int32(0)), NotJudged: new(int32(0))}
		if reason, message := r.outcome("rule-0", status); reason != policyv1alpha1.ReasonComplete || !strings.Contains(message, fmt.Sprintf("(%d of them aren't in the reports)", unlisted)) {
			t.Errorf("%s: %s", reason, message)
		}
		r = r.again()
	}
}

// TestUnwrittenViolation: a limit stops the audit of one rule, and the violations of
// another one, which is complete, can't be written.
func TestUnwrittenViolation(t *testing.T) {
	r := newRun()
	n := r.reportsOf("ns")
	n.unwritable = errors.New("quota")
	n.findings[objectKey{configMaps, "x"}] = &record{findings: []finding{{rule: "r", outcome: judge.Violated}}}
	status := policyv1alpha1.RuleStatus{Covered: new(int32(1)), Violations: new(int32(1)), Exempted: new(int32(0)), Pending: new(int32(0)), NotJudged: new(int32(0))}
	for _, stop := range []string{"", policyv1alpha1.ReasonLimitReached, policyv1alpha1.ReasonReportsUnavailable} {
		r.stop(stop, "message")
		if reason, _ := r.outcome("r", status); reason != policyv1alpha1.ReasonReportsUnavailable {
			t.Errorf("stopped by %q: %s", stop, reason)
		}
		if reason, _ := r.outcome("other", status); reason != policyv1alpha1.ReasonComplete {
			t.Errorf("another rule, stopped by %q: %s", stop, reason)
		}
	}
}

// TestPanicBeforeRules checks an object of which not even the rules could be found out.
func TestPanicBeforeRules(t *testing.T) {
	r := newRun(nil) // makes it panic
	n := r.reportsOf("ns")
	n.findings[objectKey{configMaps, "x"}] = &record{findings: []finding{{rule: "r", outcome: judge.Violated}}}
	object, err := decode(configMapKind, []byte(`{"metadata":{"name":"x","namespace":"ns"}}`))
	if err != nil {
		t.Fatal(err)
	}
	r.look(t.Context(), configMapKind, object)
	if r.unreadable[configMaps] == "" || !r.keep(configMaps) {
		t.Error("nobody would notice that the object wasn't looked at")
	}
}

// TestPruneAfterFailure: one object can't be prepared. Its earlier mark isn't known, so it
// can't be pruned, but the violations of objects that were deleted go.
func TestPruneAfterFailure(t *testing.T) {
	r := newRun(&policyv1alpha1.Rule{Name: "r", Spec: policyv1alpha1.RuleSpec{Match: policyv1alpha1.RuleMatch{APIGroups: []string{"*"}}}})
	for _, namespace := range []string{"ns", "other"} {
		n := r.reportsOf(namespace)
		n.addCompliant(configMaps, seal{1}, compliant{rules: 1})
		n.findings[objectKey{configMaps, "deleted"}] = &record{findings: []finding{{rule: "r", outcome: judge.Violated}}}
	}
	r.subject("ns", "x").failed("the schema can't be read")
	r.prune()
	n, other := r.reportsOf("ns"), r.reportsOf("other")
	if len(n.compliant[configMaps]) != 1 || len(n.findings) != 1 || n.findings[objectKey{configMaps, "x"}] == nil {
		t.Errorf("contents = %+v", n.contents)
	}
	if !other.empty() {
		t.Errorf("another namespace keeps %+v", other.contents)
	}
}

func TestReadIgnoresNonsense(t *testing.T) {
	c := newContents(seals{[]byte("k")}, "ns")
	for _, annotation := range []string{"", "x", `{"marks": {"configmaps": "AAAA"}}`, `{"marks": 1}`, `{"seal": "00", "marks": {}}`} {
		r := emptyReport("ns", 0)
		r.Metadata.Annotations = map[string]string{compliantAnnotation: annotation}
		r.Results = []reportResult{{Policy: "p"}, {Policy: "p", Resources: []reportResource{{Name: "a"}}}, {
			Policy: "p", Resources: []reportResource{{Name: "a"}}, Properties: map[string]string{propertyResource: "configmaps"},
		}}
		c.read(r)
	}
	if !c.empty() {
		t.Errorf("contents = %+v", c)
	}
}

func TestRetryDelay(t *testing.T) {
	for _, test := range []struct {
		reason   judge.Reason
		attempts int
		want     time.Duration
	}{
		{judge.ReasonRefused, 0, time.Minute},
		{judge.ReasonRefused, 1, time.Minute},
		{judge.ReasonRefused, 3, 4 * time.Minute},
		{judge.ReasonRefused, 1000, maxRetryDelay},
		{judge.ReasonUnavailable, 1000, 30 * time.Minute},
		{judge.ReasonRateLimited, 1000, 30 * time.Minute},
	} {
		if got := retryDelay(string(test.reason), test.attempts, time.Hour); got != test.want {
			t.Errorf("%s after %d attempts: %s, want %s", test.reason, test.attempts, got, test.want)
		}
	}
}

var (
	passedVerdicts   = []judge.Verdict{{Outcome: judge.Passed, Scored: true}}
	violatedVerdicts = []judge.Verdict{{Outcome: judge.Violated, Scored: true}}
	timedOutVerdicts = []judge.Verdict{{Outcome: judge.CouldNotJudge, Scored: true, Failure: judge.Failure{
		Component: judge.ComponentLLM, Reason: judge.ReasonTimeout, Message: "m",
	}}}
)

// TestBreakerInOneNamespace checks that answers of the decision model don't hide that
// the LLM fails, and that failures in one namespace pause only that one.
func TestBreakerInOneNamespace(t *testing.T) {
	b, now := newBreaker(time.Hour), time.Now()
	paused := func(namespace string) time.Duration {
		until, message := b.openFor(namespace, now)
		if message == "" {
			return 0
		}
		return until.Sub(now)
	}
	fail := func(want time.Duration) {
		t.Helper()
		for i := range maxFailures {
			if paused("a") != 0 {
				t.Fatalf("paused after %d failures", i)
			}
			b.observe("a", passedVerdicts, now)
			b.observe("a", timedOutVerdicts, now)
		}
		b.observe("a", timedOutVerdicts, now) // it was asked before the pause
		if got := paused("a"); got != want {
			t.Errorf("paused for %s, want %s", got, want)
		}
		if b.open(now) != "" || paused("b") != 0 {
			t.Error("other namespaces are paused")
		}
	}
	fail(minBackoff)
	now = now.Add(minBackoff)
	fail(2 * minBackoff)
	now = now.Add(2 * minBackoff)
	b.observe("a", violatedVerdicts, now)
	fail(minBackoff)
	if _, message := b.openFor("a", now); !strings.Contains(message, "LLM") {
		t.Errorf("message = %q", message)
	}
	b.forget(now.Add(day))
	if len(b.judges[judge.ComponentLLM].namespaces) != 1 {
		t.Error("the namespace is forgotten too early")
	}
	b.forget(now.Add(day + time.Second))
	if o := b.judges[judge.ComponentLLM]; len(o.namespaces) != 0 || len(o.inRow) != 0 || o.fresh != 0 {
		t.Errorf("the namespace isn't forgotten: %+v", o)
	}
}

// TestBreakerOutage counts the requests to an LLM that is down, in clusters with
// different numbers of namespaces, over several pauses.
func TestBreakerOutage(t *testing.T) {
	for _, namespaces := range []int{1, 4, 5, 19, 20, 500} {
		b, now := newBreaker(time.Hour), time.Now()
		for round := range 10 {
			calls := 0
			for range 100 {
				for i := range namespaces {
					name := fmt.Sprint(i)
					if _, held := b.openFor(name, now); held != "" || b.open(now) != "" {
						continue
					}
					calls++
					b.observe(name, passedVerdicts, now)
					b.observe(name, timedOutVerdicts, now)
				}
			}
			if limit := (maxFreshNamespaces - 1) * maxFailures; calls > limit {
				t.Errorf("%d namespaces, round %d: %d requests, want at most %d", namespaces, round, calls, limit)
			}
			now = now.Add(time.Hour)
		}
		b.observe("0", violatedVerdicts, now)
		// Nothing waits after an answer, and another outage costs more, but not much.
		for i := range namespaces {
			if _, held := b.openFor(fmt.Sprint(i), now); held != "" && namespaces >= maxFreshNamespaces || b.open(now) != "" {
				t.Errorf("%d namespaces: %d is still paused after an answer", namespaces, i)
			}
		}
		calls := 0
		for range 100 {
			for i := range namespaces {
				if _, held := b.openFor(fmt.Sprint(i), now); held == "" && b.open(now) == "" {
					calls++
					b.observe(fmt.Sprint(i), timedOutVerdicts, now)
				}
			}
		}
		if limit := maxNamespaces * maxFailures; calls > limit {
			t.Errorf("%d namespaces: another outage takes %d requests, want at most %d", namespaces, calls, limit)
		}
	}
}

// TestBreakerWithBadNamespaces checks that namespaces in which the LLM never answers
// don't pause the others again and again.
func TestBreakerWithBadNamespaces(t *testing.T) {
	b, now := newBreaker(time.Hour), time.Now()
	for round := range 10 {
		for i := range maxNamespaces - 1 {
			for range 10 {
				b.observe(fmt.Sprint("bad-", i), timedOutVerdicts, now)
			}
		}
		// Every general pause knows five of them better.
		if message := b.open(now); round > maxNamespaces/maxFreshNamespaces && message != "" {
			t.Errorf("round %d: %s", round, message)
		}
		now = now.Add(time.Hour)
	}
}

// TestBreakerRemembers: five namespaces have manifests that never get an answer, and others
// that do. They can pause everything once, not whenever a judge has answered.
func TestBreakerRemembers(t *testing.T) {
	b, now := newBreaker(time.Hour), time.Now()
	pauses := 0
	round := func(namespaces string) {
		b.forget(now)
		for range 2 {
			for i := range maxFreshNamespaces {
				b.observe(fmt.Sprint(namespaces, i), timedOutVerdicts, now)
			}
		}
		if b.open(now) != "" {
			pauses++
		}
		now = now.Add(time.Hour)
		b.observe("good", violatedVerdicts, now)
		for i := range maxFreshNamespaces {
			b.observe(fmt.Sprint(namespaces, i), violatedVerdicts, now)
		}
		if _, message := b.openFor(fmt.Sprint(namespaces, 0), now); message != "" || b.open(now) != "" {
			t.Error("an answer doesn't end the pause")
		}
	}
	for range 50 {
		round("bad-")
	}
	if pauses != 1 {
		t.Errorf("the same namespaces caused %d pauses", pauses)
	}
	round("other-")
	if pauses != 2 {
		t.Error("an outage in other namespaces isn't noticed")
	}
	now = now.Add(day + time.Hour)
	round("bad-")
	if pauses != 3 {
		t.Error("namespaces without failures for a day don't count as fresh")
	}
}

// TestBreakerIgnoresTheEngine checks that a busy engine doesn't look like a judge that is
// down. No answer would ever say that it works again.
func TestBreakerIgnoresTheEngine(t *testing.T) {
	b := newBreaker(time.Hour)
	for range 10 * maxFailures {
		b.observe("ns", []judge.Verdict{{Outcome: judge.CouldNotJudge, Failure: judge.Failure{
			Component: judge.ComponentEngine, Reason: judge.ReasonTimeout,
		}}}, time.Now())
	}
	if len(b.judges) != 0 {
		t.Errorf("judges = %+v", b.judges)
	}
}

// listServer serves ConfigMaps of the given sizes like an API server.
type listServer struct {
	sizes    []int
	expire   string // the token that has expired
	noPages  bool
	requests []string
	limits   []int
}

func (s *listServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	token := query.Get("continue")
	limit, _ := strconv.Atoi(query.Get("limit"))
	s.requests, s.limits = append(s.requests, token), append(s.limits, limit)
	w.Header().Set("Content-Type", "application/json")
	if token != "" && token == s.expire {
		s.expire = ""
		w.WriteHeader(http.StatusGone)
		_, _ = fmt.Fprintf(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Expired","code":410,`+
			`"metadata":{"continue":%q}}`, token)
		return
	}
	first, _ := strconv.Atoi(token)
	end, next := len(s.sizes), ""
	if !s.noPages && first+limit < end {
		end = first + limit
		next = strconv.Itoa(end)
	}
	_, _ = fmt.Fprint(w, `{"apiVersion":"v1","items":[`)
	for i := first; i < end; i++ {
		if i > first {
			_, _ = fmt.Fprint(w, ",")
		}
		_, _ = fmt.Fprintf(w, `{"metadata":{"name":"cm-%d"},"data":{"a":"%s"}}`, i, strings.Repeat("x", s.sizes[i]))
	}
	_, _ = fmt.Fprintf(w, `],"kind":"ConfigMapList","metadata":{"continue":%q}}`, next)
}

func (s *listServer) lister(t *testing.T) lister {
	t.Helper()
	server := httptest.NewServer(s)
	t.Cleanup(server.Close)
	l, err := newLister(&rest.Config{Host: server.URL, QPS: 1000, Burst: 1000})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

var configMapKind = served.Kind{
	GVK: schema.GroupVersionKind{Version: "v1", Kind: "ConfigMap"}, Resource: configMaps, Namespaced: true,
}

// TestPages checks that every object is seen once, whatever its size, and that never
// more of them are in memory than allowed.
func TestPages(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	mixed := make([]int, 300)
	for i := range mixed {
		if random.IntN(20) == 0 {
			mixed[i] = random.IntN(3 << 20)
		}
	}
	for name, s := range map[string]*listServer{
		"none": {}, "small": {sizes: make([]int, 120)}, "expired": {sizes: make([]int, 120), expire: "50"}, "mixed": {sizes: mixed},
		"one that exceeds a page": {sizes: []int{1, pageBytes + 1, 1}},
	} {
		t.Run(name, func(t *testing.T) {
			var names []string
			err := s.lister(t).eachPage(t.Context(), kindPath(configMapKind, ""), func(page []json.RawMessage) error {
				bytes := 0
				for _, raw := range page {
					bytes += len(raw)
					object, err := decode(configMapKind, raw)
					if err != nil {
						return err
					}
					if object.GetKind() != configMapKind.GVK.Kind || object.GetAPIVersion() != "v1" {
						t.Errorf("object = %s %s", object.GetAPIVersion(), object.GetKind())
					}
					names = append(names, object.GetName())
				}
				if bytes > pageBytes && len(page) > 1 {
					t.Errorf("a page has %d objects and %d bytes", len(page), bytes)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			for i, name := range names {
				if name != fmt.Sprintf("cm-%d", i) {
					t.Fatalf("object %d is %s", i, name)
				}
			}
			if len(names) != len(s.sizes) {
				t.Errorf("%d objects, want %d; requests %q with limits %v", len(names), len(s.sizes), s.requests, s.limits)
			}
		})
	}
}

func TestBadLists(t *testing.T) {
	use := func([]json.RawMessage) error { return nil }
	s := &listServer{noPages: true, sizes: slices.Repeat([]int{1 << 20}, 60)}
	if err := s.lister(t).eachPage(t.Context(), kindPath(configMapKind, ""), use); !errors.Is(err, errNoPages) {
		t.Errorf("a server without pages: %v", err)
	}
	s = &listServer{sizes: []int{maxObjectBytes + 1}}
	if err := s.lister(t).eachPage(t.Context(), kindPath(configMapKind, ""), use); !errors.Is(err, errTooLong) {
		t.Errorf("a huge object: %v", err)
	}
	for _, body := range []string{"", "[]", `{"items": 1}`, `{"items": [{}`, `{"items": [`} {
		if _, err := readList(strings.NewReader(body), func(json.RawMessage) error { return nil }); err == nil {
			t.Errorf("%q is accepted", body)
		}
	}
	if _, err := readList(strings.NewReader(`{"items": null, "metadata": {}}`), nil); err != nil {
		t.Error(err)
	}
}

// TestFairQueue checks the order, and that dropping candidates early doesn't change who
// has a turn.
func TestFairQueue(t *testing.T) {
	random := rand.New(rand.NewPCG(3, 4))
	for range 200 {
		limit := 1 + random.IntN(10)
		bounded, all := queue{limit: limit, random: random.Uint32}, queue{limit: 1 << 20, random: random.Uint32}
		for i, since := range random.Perm(random.IntN(300)) {
			c := candidate{
				namespace: fmt.Sprint(random.IntN(1 + random.IntN(20))), name: fmt.Sprint(i), id: uint64(i), since: int64(since),
			}
			bounded.add(c)
			all.add(c)
		}
		turns := func(q *queue) (names []string) {
			for _, c := range q.fair()[:min(limit, len(q.items))] {
				names = append(names, c.name)
			}
			return names
		}
		if got, want := turns(&bounded), turns(&all); !slices.Equal(got, want) {
			t.Fatalf("limit %d: turns %q, want %q", limit, got, want)
		}
	}
	q := queue{limit: 100, random: random.Uint32}
	for i := range 50 {
		q.add(candidate{namespace: "busy", name: fmt.Sprint(i), since: int64(i)})
	}
	q.add(candidate{namespace: "quiet", name: "x", since: 1000})
	if order := q.fair(); order[1].name != "x" || order[0].name != "0" || order[2].name != "1" {
		t.Errorf("order = %+v", order[:3])
	}
}

func TestDailyLimit(t *testing.T) {
	s, now := NewState(nil, client.ObjectKey{}), time.Now()
	take := func(want, limit int, now time.Time) int {
		t.Helper()
		granted, _, err := s.take(t.Context(), want, limit, now)
		if err != nil {
			t.Fatal(err)
		}
		return granted
	}
	if got := []int{take(50, 70, now), take(50, 70, now), take(50, 70, now.Add(day-time.Second))}; !slices.Equal(got, []int{50, 20, 0}) {
		t.Errorf("granted %v", got)
	}
	if u, err := s.giveBack(t.Context(), 5, now); err != nil || u.Judgments != 65 {
		t.Errorf("usage = %+v, %v", u, err)
	}
	if got := take(50, 60, now); got != 0 { // a lower limit
		t.Errorf("granted %d above the limit", got)
	}
	if got := take(50, 70, now.Add(-time.Hour)); got != 5 { // a clock that went back
		t.Errorf("granted %d", got)
	}
	if got := take(50, 70, now.Add(day)); got != 50 {
		t.Errorf("granted %d the day after", got)
	}
}

// TestShares lets a busy namespace take what it can, every hour, and checks what is left
// for others and that the whole limit can be used in a day.
func TestShares(t *testing.T) {
	const limit = 5000
	var s shares
	start := time.Now()
	u := usage{Since: start}
	take := func(namespace string, most int, now time.Time) (taken int) {
		for taken < most && u.Judgments < limit && s.allows(namespace, u, u.Judgments, limit, now) {
			s.count(namespace, u)
			u.Judgments++
			taken++
		}
		return taken
	}
	for hour := range 24 {
		now := start.Add(time.Duration(hour) * time.Hour)
		take("busy", 1000, now)
		take("busy too", 1000, now)
		if quiet := fmt.Sprint("quiet-", hour); take(quiet, 10, now) != 10 {
			t.Errorf("hour %d: a quiet namespace gets nothing after %d judgments", hour, u.Judgments)
		}
	}
	take("busy", limit, start.Add(day-time.Minute))
	if u.Judgments < limit-10 {
		t.Errorf("only %d judgments could be used", u.Judgments)
	}
	u = usage{Since: start.Add(day)}
	if got := take("busy", limit, u.Since); got != limit/2 {
		t.Errorf("%d judgments the next day", got)
	}
	for i := range 50 { // as docs/audit.md says
		take(fmt.Sprint("small-", i), limit, u.Since)
	}
	if u.Judgments != limit {
		t.Errorf("51 namespaces can take only %d judgments at once", u.Judgments)
	}
	for _, limit := range []int{1, 2, 3} {
		if s := (&shares{}); !s.allows("a", u, 0, limit, u.Since) {
			t.Errorf("with a limit of %d nothing is judged", limit)
		}
	}
}

func TestConfig(t *testing.T) {
	valid := Config{Interval: time.Hour, MaxJudgments: 1, MaxPerDay: 1, Rate: 1, Concurrency: 1}
	if err := valid.Validate(); err != nil {
		t.Error(err)
	}
	for name, change := range map[string]func(*Config){
		"interval": func(c *Config) { c.Interval = time.Second }, "max-judgments ": func(c *Config) { c.MaxJudgments = 0 },
		"per-day": func(c *Config) { c.MaxPerDay = 0 },
		"rate":    func(c *Config) { c.Rate = 0 }, "concurrency": func(c *Config) { c.Concurrency = 0 },
	} {
		c := valid
		change(&c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestManyExemptions: whoever writes exemptions in one namespace must not make the audit slow
// for everybody. Comparing every object with every exemption took most of a minute here.
func TestManyExemptions(t *testing.T) {
	const namespace, prefix, exemptions, resources, objects = "ns", "many-", 2000, 100, 1000
	r := newRun()
	for i := range 20 {
		r.rules = append(r.rules, &policyv1alpha1.Rule{Name: fmt.Sprint(prefix, i), Spec: policyv1alpha1.RuleSpec{
			Match: policyv1alpha1.RuleMatch{APIGroups: []string{""}},
		}})
	}
	list := make([]policyv1alpha1.Exemption, exemptions)
	for i := range list {
		e := &list[i]
		e.Name, e.Namespace, e.Spec.Rules = fmt.Sprint("e-", i), namespace, []string{prefix + "0"}
		for j := range resources {
			e.Spec.Resources = append(e.Spec.Resources, policyv1alpha1.ExemptedResource{Resource: configMapResource, Name: fmt.Sprintf("cm-%d-%d", i, j)})
		}
	}
	started := time.Now()
	r.exemptions = match.NewExemptions(list)
	for i := range objects {
		object := &unstructured.Unstructured{Object: map[string]any{}}
		object.SetNamespace(namespace)
		object.SetName(fmt.Sprintf("cm-%d-0", i))
		rules, exempted := r.covering(t.Context(), configMapKind, object)
		if len(rules) != len(r.rules)-1 || len(exempted) != 1 || exempted[0].exemption != &list[i] {
			t.Fatalf("%s: %d rules, exemptions: %v", object.GetName(), len(rules), exempted)
		}
	}
	if took := time.Since(started); took > 10*time.Second {
		t.Errorf("%d objects took %s", objects, took)
	}
}

// TestFollowUps: everybody can cause that something is admitted without being judged, so it
// must not cause audits all the time. But one always follows.
func TestFollowUps(t *testing.T) {
	var f followUps
	begin := time.Now()
	var audits []time.Duration
	const lasts = time.Hour
	last := time.Duration(0) // when the webhook last told about it
	due := time.Duration(math.MaxInt64)
	for at := time.Duration(0); at < 2*lasts; at += time.Second {
		now := begin.Add(at)
		if at >= due {
			audits = append(audits, at)
			if due = at + f.limit(24*time.Hour, now); due == at {
				t.Fatal("the next audit is due at once")
			}
		}
		if at < lasts && at%signalled == 0 {
			last = at
			due = min(due, at+f.ask(now, now)) // the queue keeps the first
		}
	}
	if audits[0] != followUpTime || len(audits) > int(lasts/followUpPause)+2 {
		t.Errorf("%d audits, the first after %s", len(audits), audits[0])
	}
	if end := audits[len(audits)-1]; end < last+signalled || end > last+followUpPause+followUpTime {
		t.Errorf("the last audit is at %s, but something was admitted until %s", end, last+signalled)
	}
	if wait := f.ask(begin.Add(3*lasts), begin.Add(3*lasts+time.Hour)); wait != time.Hour {
		t.Errorf("while the judges are down, an audit follows after %s", wait)
	}
}

// signalled is how often the webhook tells about it, signalInterval in its package.
const signalled = 30 * time.Second
