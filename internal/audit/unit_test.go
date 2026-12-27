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
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/vfarcic/dot-policy/internal/judge"
)

// TestReportSizes checks that no report exceeds what the API server accepts, and that
// nothing is lost when they are read back.
func TestReportSizes(t *testing.T) {
	c := newContents()
	configMaps := schema.GroupResource{Resource: "configmaps"}
	number := func(i int) (f fingerprint) {
		copy(f[:], fmt.Sprintf("%016d", i))
		return f
	}
	for i := range 20_000 {
		c.addCompliant(configMaps, number(i), compliant{rules: 3})
	}
	for i := range 3000 { // many kinds with one object each
		c.addCompliant(schema.GroupResource{Group: strings.Repeat("g", 200), Resource: fmt.Sprintf("r%d", i)}, number(i), compliant{rules: 1})
	}
	for i := range 1500 {
		c.findings[objectKey{configMaps, fmt.Sprintf("cm-%d", i)}] = &record{
			fingerprint: number(i), apiVersion: "v1", kind: "ConfigMap", uid: "u", passed: 1, attempts: 2, redacted: "a, b",
			findings: []finding{
				{rule: "a", severity: "high", mode: "Audit", outcome: judge.Violated, message: strings.Repeat("\u754c", 1000), seconds: 5},
				{rule: "b", severity: "low", mode: "Enforce", outcome: judge.CouldNotJudge, reason: "Timeout", message: "m", seconds: 6},
			},
		}
	}
	reports, err := c.reports("ns")
	if err != nil {
		t.Fatal(err)
	}
	back := newContents()
	var pass int64
	names := map[string]bool{}
	for _, report := range reports {
		encoded, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		if len(encoded) > 1_000_000 || len(report.Metadata.Annotations[compliantAnnotation]) > 250_000 {
			t.Errorf("%s has %d bytes, %d in the annotation", report.Metadata.Name, len(encoded),
				len(report.Metadata.Annotations[compliantAnnotation]))
		}
		names[report.Metadata.Name] = true
		pass += report.Summary.Pass
		back.read(report)
	}
	if len(names) != len(reports) || pass != 20_000*3+3000+1500 {
		t.Errorf("%d reports, %d names, %d passes", len(reports), len(names), pass)
	}
	if !reflect.DeepEqual(c, back) {
		t.Error("what was read differs from what was written")
	}
	if again, _ := back.reports("ns"); !reflect.DeepEqual(again, reports) {
		t.Error("the same contents give other reports")
	}
}

func TestReadIgnoresNonsense(t *testing.T) {
	c := newContents()
	for _, annotation := range []string{"", "x", `{"configmaps": "AAAA"}`, `{"configmaps": 1}`} {
		r := emptyReport("ns", 0)
		r.Metadata.Annotations = map[string]string{compliantAnnotation: annotation}
		r.Results = []reportResult{{Policy: "p"}, {Policy: "p", Resources: []reportResource{{Name: "a"}}}}
		c.read(r)
	}
	if len(c.findings)+len(c.compliant) != 0 {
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
	now = now.Add(minBackoff)
	b.observe(failed, now)
	if got := b.pause(now); got != 2*minBackoff {
		t.Errorf("second pause = %s", got)
	}
	now = now.Add(2 * minBackoff)
	b.observe([]judge.Verdict{{Outcome: judge.Violated, Scored: true}}, now)
	b.observe(failed, now)
	if b.open(now) != "" {
		t.Error("one failure after an answer opens it")
	}
}

// expiringReader answers the second request like an API server that has dropped the
// snapshot.
type expiringReader struct {
	client.Reader
	requests []string
}

func (r *expiringReader) List(_ context.Context, list client.ObjectList, options ...client.ListOption) error {
	o := (&client.ListOptions{}).ApplyOptions(options)
	r.requests = append(r.requests, o.Continue)
	switch o.Continue {
	case "":
		list.SetContinue("old")
	case "old":
		err := apierrors.NewResourceExpired("too old")
		err.ErrStatus.Continue = "new"
		return err
	default:
		list.SetContinue("")
	}
	return nil
}

func TestExpiredPages(t *testing.T) {
	reader, pages := &expiringReader{}, 0
	err := eachPage(t.Context(), reader, &corev1.PodList{}, 1, func() error { pages++; return nil })
	if err != nil || pages != 2 || !reflect.DeepEqual(reader.requests, []string{"", "old", "new"}) {
		t.Errorf("err = %v, %d pages, requests %q", err, pages, reader.requests)
	}
}

type fakeDiscovery struct{ discovery.DiscoveryInterface }

func (fakeDiscovery) ServerGroupsAndResources() ([]*metav1.APIGroup, []*metav1.APIResourceList, error) {
	version := func(gv string) metav1.GroupVersionForDiscovery {
		parsed, _ := schema.ParseGroupVersion(gv)
		return metav1.GroupVersionForDiscovery{GroupVersion: gv, Version: parsed.Version}
	}
	group := func(name string, versions ...string) *metav1.APIGroup {
		g := &metav1.APIGroup{Name: name}
		for _, v := range versions {
			g.Versions = append(g.Versions, version(name+"/"+v))
		}
		g.PreferredVersion = g.Versions[0]
		return g
	}
	list := func(gv string, names ...string) *metav1.APIResourceList {
		l := &metav1.APIResourceList{GroupVersion: gv}
		for _, name := range names {
			l.APIResources = append(l.APIResources, metav1.APIResource{Name: name, Kind: strings.ToUpper(name), Verbs: []string{"list"}})
		}
		return l
	}
	return []*metav1.APIGroup{group("a", "v2", "v1"), group("b", "v2", "v1")},
		[]*metav1.APIResourceList{list("a/v1", "x", "x/status", "y"), list("a/v2", "x"), list("b/v1", "z")},
		&discovery.ErrGroupDiscoveryFailed{Groups: map[schema.GroupVersion]error{{Group: "b", Version: "v2"}: fmt.Errorf("down")}}
}

// TestDiscovery checks that every kind is used in one version, and that a group of
// which a version failed is left out.
func TestDiscovery(t *testing.T) {
	found, err := discoverKinds(fakeDiscovery{})
	if err != nil {
		t.Fatal(err)
	}
	want := []kind{
		{gvk: schema.GroupVersionKind{Group: "a", Version: "v2", Kind: "X"}, resource: schema.GroupResource{Group: "a", Resource: "x"}},
		{gvk: schema.GroupVersionKind{Group: "a", Version: "v1", Kind: "Y"}, resource: schema.GroupResource{Group: "a", Resource: "y"}},
	}
	if !reflect.DeepEqual(found.kinds, want) || found.failed["b"] == nil || len(found.failed) != 1 {
		t.Errorf("found = %+v", found)
	}
}

func TestConfig(t *testing.T) {
	valid := Config{Interval: time.Hour, MaxJudgments: 1, Rate: 1, Concurrency: 1}
	if err := valid.Validate(); err != nil {
		t.Error(err)
	}
	for name, change := range map[string]func(*Config){
		"interval": func(c *Config) { c.Interval = time.Second }, "max-judgments": func(c *Config) { c.MaxJudgments = 0 },
		"rate": func(c *Config) { c.Rate = 0 }, "concurrency": func(c *Config) { c.Concurrency = 0 },
	} {
		c := valid
		change(&c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
