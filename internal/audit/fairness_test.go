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
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/rest"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/judge"
)

// The tests in this file check that one user can neither hide an object nor take the
// judges away from the others.

// TestCraftedNames checks names that mean something in a field selector. Those of RBAC
// objects can have nearly any character.
func TestCraftedNames(t *testing.T) {
	f := newFixture(t)
	role := func(name, verb string) {
		f.create(&rbacv1.Role{Name: name, Namespace: f.namespace, Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{verb}},
		}})
	}
	role(harmless, "get")
	names := []string{"evil", "good,metadata.name=good", "x,metadata.name=y", "a,b", "a=b", "a!=b", `a\,b`, `a\`, "a b", "a&limit=0", "a+b", "ü"}
	for _, name := range names {
		role(name, bad)
	}
	f.rule("r", "roles")
	f.runAsking(len(names)+1, "every name")
	f.expect("r", int32(len(names)+1), int32(len(names)), 0, 0, policyv1alpha1.ReasonComplete)
	results := f.results(f.namespace)
	for _, name := range names {
		if results[name+" r"].Result != resultFail {
			t.Errorf("%q isn't reported", name)
		}
	}
	f.restart(k8s, config)
	f.runAsking(0, "after a restart")
}

// TestAnotherObject checks a server that ignores field selectors, as an aggregated one may.
func TestAnotherObject(t *testing.T) {
	for _, other := range []string{`{"name":"other","namespace":"ns"}`, `{"name":"x","namespace":"other"}`, `{}`} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"items":[{"metadata":%s}]}`, other)
		}))
		l, err := newLister(&rest.Config{Host: server.URL})
		if err != nil {
			t.Fatal(err)
		}
		if object, err := l.one(t.Context(), configMapKind, "ns", "x"); object != nil || !errors.Is(err, errAnotherObject) {
			t.Errorf("%s: %v, %v", other, object, err)
		}
		server.Close()
	}
}

// TestEmptyPage checks a server that filters after it has made pages. Without the object,
// but with more pages, nobody knows whether the object still exists.
func TestEmptyPage(t *testing.T) {
	for token, want := range map[string]error{"": nil, "more": errNoObject} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"metadata":{"continue":%q},"items":[]}`, token)
		}))
		l, err := newLister(&rest.Config{Host: server.URL})
		if err != nil {
			t.Fatal(err)
		}
		if object, err := l.one(t.Context(), configMapKind, "ns", "x"); object != nil || !errors.Is(err, want) {
			t.Errorf("token %q: %v, %v", token, object, err)
		}
		server.Close()
	}
}

// put creates or changes a ConfigMap.
func (f *fixture) put(namespace, name, value string) {
	f.Helper()
	cm := &corev1.ConfigMap{Name: name, Namespace: namespace, Data: map[string]string{noteKey: value}}
	if err := k8s.Update(f.Context(), cm); err == nil {
		return
	} else if !apierrors.IsNotFound(err) {
		f.Fatal(err)
	}
	f.create(cm)
}

// TestDailyShare: one namespace changes more objects than the daily limit allows. What
// happens elsewhere, also to cluster-scoped objects, is noticed by the next audits.
func TestDailyShare(t *testing.T) {
	f := newFixture(t)
	f.config.MaxJudgments, f.config.MaxPerDay = 10, 50
	f.restart(k8s, config)
	f.rule("r", "configmaps", "storageclasses")
	busy := f.otherNamespace("busy")
	judged := 0
	for hour := range 24 {
		for i := range 12 {
			f.put(busy, fmt.Sprintf("cm-%02d", i), fmt.Sprint("changed ", hour))
		}
		switch hour {
		case 7:
			f.configMap("victim", bad)
		case 12:
			f.create(&storagev1.StorageClass{Name: "victim", Provisioner: "example.com/" + bad})
		}
		f.run()
		judged += f.judges.asked()
		if hour == 7 && len(f.results(f.namespace)) != 1 {
			t.Error("the violation in another namespace isn't found")
		}
		if hour == 12 && len(f.results("")) != 1 {
			t.Error("the violation of a cluster-scoped object isn't found")
		}
		if hour == 6 {
			if c := f.status("r").Conditions[0]; c.Reason != policyv1alpha1.ReasonDailyLimitReached || !strings.Contains(c.Message, "is kept for namespaces") {
				t.Errorf("condition = %+v", c)
			}
		}
		f.offset += time.Hour
	}
	if judged < 45 || judged > 50 {
		t.Errorf("%d judgments in a day", judged)
	}
}

// TestFailuresInOneNamespace: the LLM never answers about some objects, and those that
// comply elsewhere never need it, so nothing says that it works.
func TestFailuresInOneNamespace(t *testing.T) {
	for name, change := range map[string]bool{"the same objects": false, "objects that change": true} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.judges.poison = "poisonous"
			f.rule("r", "configmaps")
			hostile := f.otherNamespace("hostile")
			const poisonous, good = 12, 60
			poison := func(version int) {
				for i := range poisonous {
					f.put(hostile, fmt.Sprintf("cm-%02d", i), fmt.Sprint(bad, " poisonous ", version))
				}
			}
			poison(0)
			for i := range good {
				f.configMap(fmt.Sprintf("cm-%02d", i), "fine")
			}
			f.run()
			if pending := *f.status("r").Pending; pending > poisonous {
				t.Errorf("%d objects are pending after the first audit", pending)
			}
			calls := 0
			for audit := range 8 {
				if change {
					poison(audit + 1)
				}
				f.put(f.namespace, "new", fmt.Sprint("fine ", audit))
				f.offset += time.Hour
				f.judges.asked()
				f.run()
				calls += f.judges.asked()
				status := f.expect("r", poisonous+good+1, 0, *f.status("r").NotJudged, *f.status("r").Pending, f.status("r").Conditions[0].Reason)
				if *status.Pending > poisonous {
					t.Errorf("audit %d: %d objects are pending", audit, *status.Pending)
				}
			}
			if limit := 8 * (1 + maxFailures + f.config.Concurrency); calls > limit {
				t.Errorf("%d judgments, want at most %d", calls, limit)
			}
		})
	}
}

// TestOutage checks that a judge that is down for everybody is asked only a few times.
func TestOutage(t *testing.T) {
	f := newFixture(t)
	f.rule("r", "configmaps")
	for i := range 8 {
		namespace := f.otherNamespace("outage")
		for j := range 5 {
			f.put(namespace, fmt.Sprint("cm-", j), fmt.Sprint(bad, i))
		}
	}
	f.judges.fail(nil, &judge.Error{Reason: judge.ReasonTimeout, Message: "no answer in time"})
	for audit := range 5 {
		next := f.run()
		if calls := f.judges.asked(); calls < 1 || calls > maxFreshNamespaces*2+f.config.Concurrency {
			t.Errorf("audit %d: %d judgments", audit, calls)
		}
		if reason := f.status("r").Conditions[0].Reason; reason != policyv1alpha1.ReasonJudgeFailing {
			t.Errorf("audit %d: %s", audit, reason)
		}
		f.offset += next + time.Second
	}
	f.judges.fail(nil, nil)
	for range 3 {
		f.offset += f.run() + time.Second
	}
	f.expect("r", 40, 40, 0, 0, policyv1alpha1.ReasonComplete)
}
