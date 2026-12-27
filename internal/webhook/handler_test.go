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

package webhook

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"golang.org/x/sync/semaphore"
	admissionv1 "k8s.io/api/admission/v1"
)

// TestRequests checks requests that the API server wouldn't send, and those that are
// too big to read. The handler has no reader, so it panics when it needs the rules.
func TestRequests(t *testing.T) {
	h := &admissionHandler{kinds: &kindCache{}, large: semaphore.NewWeighted(maxLarge), log: logr.Discard()}
	send := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, rulesPath+"?timeout=10s", strings.NewReader(body)))
		return w
	}
	pod := `{"request": {"uid": "u", "operation": "CREATE", "kind": {"version": "v1", "kind": "Pod"},
		"resource": {"version": "v1", "resource": "pods"}, "object": {"secret": "hunter2"}}}`
	for name, tt := range map[string]struct {
		body string
		code int
	}{
		"no JSON":          {`{`, http.StatusBadRequest},
		"no request":       {`{}`, http.StatusBadRequest},
		"a panic":          {pod, http.StatusInternalServerError},
		"too big, no uid":  {strings.Repeat(" ", maxBody+1), http.StatusRequestEntityTooLarge},
		"too big, no JSON": {strings.Repeat("x", maxBody+1), http.StatusRequestEntityTooLarge},
	} {
		w := send(tt.body)
		if w.Code != tt.code || strings.Contains(w.Body.String(), "hunter2") {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}

	big := send(`{"kind": "AdmissionReview", "request": {"uid": "u", "object": "` + strings.Repeat("x", maxBody) + `"}}`)
	var review admissionv1.AdmissionReview
	if err := json.Unmarshal(big.Body.Bytes(), &review); err != nil {
		t.Fatal(err)
	}
	if r := review.Response; r.UID != "u" || r.Allowed || !strings.Contains(r.Result.Message, "too big") {
		t.Errorf("response = %+v", r)
	}
	if !h.large.TryAcquire(maxLarge) {
		t.Fatal("the memory of large requests isn't given back")
	}

	// While others use all of it, a large request must not be admitted.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, rulesPath+"?timeout=1s",
		strings.NewReader(`{"request": {"uid": "u", "object": "`+strings.Repeat("x", largeBody)+`"}}`)))
	review = admissionv1.AdmissionReview{}
	if err := json.Unmarshal(w.Body.Bytes(), &review); err != nil {
		t.Fatalf("%v: %d %s", err, w.Code, w.Body)
	}
	if r := review.Response; r.UID != "u" || r.Allowed || r.Result.Code != http.StatusTooManyRequests {
		t.Errorf("response = %+v", r)
	}
}

func TestBudget(t *testing.T) {
	for query, want := range map[string]time.Duration{
		"":             27 * time.Second,
		"?timeout=30s": 27 * time.Second,
		"?timeout=1h":  27 * time.Second,
		"?timeout=4s":  3 * time.Second,
		"?timeout=x":   27 * time.Second,
	} {
		if got := budget(httptest.NewRequest(http.MethodPost, rulesPath+query, nil)); got != want {
			t.Errorf("%q: %s, want %s", query, got, want)
		}
	}
}

func TestLimiter(t *testing.T) {
	request := func(username, namespace string) string {
		r := &admissionv1.AdmissionRequest{Namespace: namespace}
		r.UserInfo.Username = username
		return shareOf(r)
	}
	if request("system:serviceaccount:a:x", "p") != request("system:serviceaccount:a:y", "q") {
		t.Error("service accounts of a namespace have several shares")
	}
	const controller = "system:serviceaccount:kube-system:replicaset-controller"
	if request(controller, "p") == request(controller, "q") || request("jane", "p") == request("joe", "p") {
		t.Error("shares are mixed up")
	}

	l := newLimiter(1, 1, 5)
	first := l.acquire(t.Context(), "a")
	ended, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if l.acquire(ended, "a") != nil {
		t.Error("a second request got through")
	}
	if l.acquire(t.Context(), "b") == nil {
		t.Error("another share has to wait")
	}
	l.release(first)
	l.sweep()
	if len(l.shares) != 1 || l.shares["b"] == nil {
		t.Errorf("%d shares are left, want the one in use", len(l.shares))
	}
}
