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
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/client-go/rest"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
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
	role("good", "get")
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
