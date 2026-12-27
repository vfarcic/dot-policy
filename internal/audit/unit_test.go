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
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/vfarcic/dot-policy/internal/judge"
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
	} {
		if got := retryDelay(string(test.reason), test.attempts, time.Hour); got != test.want {
			t.Errorf("%s after %d attempts: %s, want %s", test.reason, test.attempts, got, test.want)
		}
	}
}

// TestBreakerNeedsTheSameJudge checks that answers of the decision model don't hide
// that the LLM is down.
func TestBreakerNeedsTheSameJudge(t *testing.T) {
	b := &breaker{interval: time.Hour, failures: map[judge.Component]int{}}
	now := time.Now()
	passed := []judge.Verdict{{Outcome: judge.Passed, Scored: true}}
	failed := []judge.Verdict{{Outcome: judge.CouldNotJudge, Scored: true, Failure: judge.Failure{
		Component: judge.ComponentLLM, Reason: judge.ReasonTimeout, Message: "m",
	}}}
	for i := range maxFailures {
		if b.open(now) != "" {
			t.Fatalf("open after %d failures", i)
		}
		b.observe(passed, now)
		b.observe(failed, now)
	}
	if message := b.open(now); !strings.Contains(message, "LLM") {
		t.Errorf("message = %q", message)
	}
	b.observe(failed, now) // it was asked before the pause
	now = now.Add(minBackoff)
	for i := range maxFailures {
		if b.open(now) != "" {
			t.Fatalf("open after %d failures after the pause", i)
		}
		b.observe(failed, now)
	}
	if got := b.pause(now); got != 2*minBackoff {
		t.Errorf("second pause = %s", got)
	}
	now = now.Add(2 * minBackoff)
	b.observe([]judge.Verdict{{Outcome: judge.Violated, Scored: true}}, now)
	for range maxFailures {
		b.observe(failed, now)
	}
	if got := b.pause(now); got != minBackoff {
		t.Errorf("pause after an answer = %s", got)
	}
}

// TestBreakerIgnoresTheEngine checks that a busy engine doesn't look like a judge that is
// down. No answer would ever say that it works again.
func TestBreakerIgnoresTheEngine(t *testing.T) {
	b := &breaker{interval: time.Hour, failures: map[judge.Component]int{}}
	for range 10 * maxFailures {
		b.observe([]judge.Verdict{{Outcome: judge.CouldNotJudge, Failure: judge.Failure{
			Component: judge.ComponentEngine, Reason: judge.ReasonTimeout,
		}}}, time.Now())
	}
	if message := b.open(time.Now()); message != "" {
		t.Error(message)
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
		bounded, all := queue{limit: limit}, queue{limit: 1 << 20}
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
	q := queue{limit: 100}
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
