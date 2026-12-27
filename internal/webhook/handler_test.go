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
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	admissionv1 "k8s.io/api/admission/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/judge"
)

// scorer is a decision model. As an LLM, it confirms everything.
type scorer func(context.Context, judge.ScoreRequest) (float64, error)

func (scorer) ID() string { return "fake" }

func (f scorer) Score(ctx context.Context, r judge.ScoreRequest) (judge.ScoreResponse, error) {
	score, err := f(ctx, r)
	if err != nil {
		return judge.ScoreResponse{}, err
	}
	response := judge.ScoreResponse{Scores: map[string]float64{}}
	for _, r := range r.Rules {
		response.Scores[r.ID] = score
	}
	return response, nil
}

func (scorer) Review(_ context.Context, r judge.ReviewRequest) (judge.ReviewResponse, error) {
	var response judge.ReviewResponse
	for _, rule := range r.Rules {
		response.Reviews = append(response.Reviews, judge.Review{RuleID: rule.ID, Violated: true, Explanation: "It does"})
	}
	return response, nil
}

func complyAfter(d time.Duration) scorer {
	return func(ctx context.Context, _ judge.ScoreRequest) (float64, error) {
		select {
		case <-time.After(d):
			return 1, nil
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
}

// hang takes as long as a judge may, and doesn't answer.
func hang(limit time.Duration) scorer {
	return func(ctx context.Context, _ judge.ScoreRequest) (float64, error) {
		if _, err := complyAfter(limit)(ctx, judge.ScoreRequest{}); err != nil {
			return 0, err
		}
		return 0, context.DeadlineExceeded
	}
}

// handlerWith returns a handler without an API server.
func handlerWith(t *testing.T, judges scorer, limits Limits, objects ...client.Object) *admissionHandler {
	t.Helper()
	engine, err := judge.New(judge.Config{DecisionModel: judges, LLM: judges, MaxConcurrent: 64})
	if err != nil {
		t.Fatal(err)
	}
	h := newHandler(limits, limits, logr.Discard())
	h.reader, h.engine = fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build(), engine
	h.kinds, h.ownNamespace = &kindCache{log: logr.Discard()}, ownNamespace
	h.unjudged = func([]*policyv1alpha1.Rule) {}
	return h
}

type call struct {
	username, operation, name, object, old string
	path, timeout                          string
}

func (c call) request() *http.Request {
	set := func(field *string, value string) {
		if *field == "" {
			*field = value
		}
	}
	set(&c.username, "jane")
	set(&c.operation, "CREATE")
	set(&c.name, "x")
	set(&c.old, "null")
	set(&c.path, rulesPath)
	set(&c.timeout, "30s")
	set(&c.object, configMapJSON(""))
	body := fmt.Sprintf(`{"kind":"AdmissionReview","apiVersion":"admission.k8s.io/v1","request":{"uid":"the-id",
		"kind":{"group":"","version":"v1","kind":"ConfigMap"},"resource":{"group":"","version":"v1","resource":"configmaps"},
		"name":%q,"namespace":"prod","operation":%q,"userInfo":{"username":%q,"groups":["a"]},
		"object":%s,"oldObject":%s,"dryRun":false,"options":{"kind":"CreateOptions"}}}`, c.name, c.operation, c.username, c.object, c.old)
	return httptest.NewRequest(http.MethodPost, c.path+"?timeout="+c.timeout, strings.NewReader(body))
}

func configMapJSON(data string) string {
	return `{"kind":"ConfigMap","apiVersion":"v1","metadata":{"name":"x","namespace":"prod"},"data":{` + data + `}}`
}

// send returns the answer to a request.
func send(t *testing.T, h http.Handler, r *http.Request) *admissionv1.AdmissionResponse {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var review admissionv1.AdmissionReview
	if err := json.Unmarshal(w.Body.Bytes(), &review); err != nil || w.Code != http.StatusOK || review.Response == nil {
		t.Errorf("HTTP %d %.200s", w.Code, w.Body)
		return &admissionv1.AdmissionResponse{Result: &metav1.Status{}}
	}
	if review.Response.UID != "the-id" {
		t.Errorf("uid = %q", review.Response.UID)
	}
	if left, _ := io.Copy(io.Discard, r.Body); left > 0 {
		t.Errorf("%d bytes weren't read", left)
	}
	return review.Response
}

func expectDenial(t *testing.T, what string, r *admissionv1.AdmissionResponse, code int32, text string) {
	t.Helper()
	if r.Allowed || r.Result.Code != code || !strings.Contains(r.Result.Message, text) {
		t.Errorf("%s: %+v", what, r)
	}
}

// TestRequests checks requests that the API server wouldn't send, and those that can't
// be read. What a user can cause has to be a denial: the API server admits after an
// error.
func TestRequests(t *testing.T) {
	h := handlerWith(t, complyAfter(0), Limits{4, 10, 100}, rule("r", nil, ""))
	nested := func(depth int) string {
		return configMapJSON(`"a":` + strings.Repeat(`[`, depth) + strings.Repeat(`]`, depth))
	}
	uid := `{"request":{"uid":"the-id",`
	for name, body := range map[string]string{
		"no JSON": `{`, "no object": `[]`, "nothing": ``, "no request": `{}`, "no uid": `{"request":{"operation":"CREATE"}}`,
		"too big, no uid": strings.Repeat(" ", maxEnvelope+1),
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, rulesPath, strings.NewReader(body)))
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	for name, body := range map[string]string{
		"objects first":     uid + `"object":{},"operation":"CREATE"}}`,
		"broken":            uid + `"operation":}}`,
		"endless envelope":  uid + `"x":"` + strings.Repeat("x", maxEnvelope) + `"}}`,
		"nested user infos": uid + `"userInfo":` + strings.Repeat("[", 20_000) + `}}`,
	} {
		expectDenial(t, name, send(t, h, httptest.NewRequest(http.MethodPost, rulesPath, strings.NewReader(body))), http.StatusForbidden, "dot-policy rejected it")
	}
	for name, object := range map[string]string{
		"as deep as the API server accepts": nested(9_900), "deeper": nested(20_000), "deep enough": nested(1_100),
		"no object": `null`, "a list": `[]`, "broken": `{"a":}`,
		"too big": configMapJSON(`"a":"` + strings.Repeat("x", maxBody) + `"`),
	} {
		expectDenial(t, name, send(t, h, call{object: object}.request()), http.StatusForbidden, "dot-policy rejected it")
	}
	if r := send(t, h, call{object: nested(500)}.request()); !r.Allowed {
		t.Errorf("a normal manifest: %+v", r)
	}
	if h.work.used != 0 || h.held.used != 0 || len(h.work.byUser) != 0 {
		t.Error("memory isn't given back")
	}
}

// TestMistakes: a panic must not admit what may have caused it, and must not quote it.
func TestMistakes(t *testing.T) {
	h := handlerWith(t, func(context.Context, judge.ScoreRequest) (float64, error) { panic("hunter2") }, Limits{4, 10, 100}, rule("r", nil, ""))
	expectDenial(t, "in a judge", send(t, h, call{}.request()), http.StatusForbidden, "couldn't be judged")
	h = handlerWith(t, func(context.Context, judge.ScoreRequest) (float64, error) { return 0, errors.New("down") }, Limits{4, 10, 100}, rule("r", nil, ""))
	h.unjudged = func([]*policyv1alpha1.Rule) { panic("hunter2") }
	r := send(t, h, call{}.request())
	expectDenial(t, "in the webhook", r, http.StatusInternalServerError, "mistake")
	if strings.Contains(r.Result.Message, "hunter2") || len(h.joint.running) != 0 {
		t.Errorf("message = %s, %d are running", r.Result.Message, len(h.joint.running))
	}
	// Without the rules, dot-policy itself is what fails.
	h.reader = interceptor.NewClient(h.reader.(client.WithWatch), interceptor.Funcs{
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			return errors.New("no cache")
		},
	})
	w := httptest.NewRecorder()
	if h.ServeHTTP(w, call{}.request()); w.Code != http.StatusInternalServerError {
		t.Errorf("without rules: %d", w.Code)
	}
}

// TestBigObjects: whoever cleans up must not be stopped by the size of what is there.
func TestBigObjects(t *testing.T) {
	const update, exempted = string(updateOperation), "exempted"
	exemption := &policyv1alpha1.Exemption{Name: "e", Namespace: "prod", Spec: policyv1alpha1.ExemptionSpec{
		Rules: []string{"r"}, Reason: "r", Resources: []policyv1alpha1.ExemptedResource{{Resource: "configmaps", Name: exempted}},
	}}
	h := handlerWith(t, complyAfter(0), Limits{4, 10, 100}, rule("r", nil, ""), exemption)
	big := `"a":"` + strings.Repeat("\\u003c", 3<<20) + `"` // 3 MiB, as Go writes "<"
	deleted := func(finalizers, data string) string {
		return `{"kind":"ConfigMap","apiVersion":"v1","metadata":{"name":"x","deletionTimestamp":"2026-01-01T00:00:00Z","finalizers":` +
			finalizers + `},"data":{` + data + `}}`
	}
	for name, c := range map[string]call{
		"a finalizer is removed": {operation: update, old: deleted(`["a","b"]`, big), object: deleted(`["b"]`, big)},
		"nothing changes":        {operation: update, old: configMapJSON(big), object: configMapJSON(big)},
		"exempted":               {name: exempted, object: configMapJSON(big)},
	} {
		if r := send(t, h, c.request()); !r.Allowed || len(r.Warnings) > 0 {
			t.Errorf("%s: %+v", name, r)
		}
	}
	expectDenial(t, "something else changes", send(t, h, call{
		operation: update, old: deleted(`["a"]`, big), object: deleted(`[]`, big+`,"b":"c"`),
	}.request()), http.StatusForbidden, "too big to judge")
}

// TestShortTimeout: whoever chooses a short timeout must not get anything admitted, and
// finds the answer when they try again.
func TestShortTimeout(t *testing.T) {
	var asked atomic.Int32
	h := handlerWith(t, func(ctx context.Context, r judge.ScoreRequest) (float64, error) {
		asked.Add(1)
		return complyAfter(1500*time.Millisecond)(ctx, r)
	}, Limits{4, 10, 100}, rule("r", nil, ""))
	r := send(t, h, call{timeout: "1s"}.request())
	expectDenial(t, "short timeout", r, http.StatusGatewayTimeout, "longer timeout")
	if r.Allowed || r.Result.Details.RetryAfterSeconds != retryShort {
		t.Errorf("response = %+v", r)
	}
	if r := send(t, h, call{}.request()); !r.Allowed || len(r.Warnings) > 0 {
		t.Errorf("the second time: %+v", r)
	}
	if asked.Load() != 1 {
		t.Errorf("%d judgments", asked.Load())
	}
}

// many sends requests with different manifests at the same time and counts the answers.
func many(t *testing.T, h *admissionHandler, username string, requests int) (admitted, unjudged, tooMany int) {
	t.Helper()
	answers := make([]*admissionv1.AdmissionResponse, requests)
	var wg sync.WaitGroup
	for i := range requests {
		wg.Go(func() {
			answers[i] = send(t, h, call{username: username, object: configMapJSON(fmt.Sprintf(`"%s":"%d"`, username, i))}.request())
		})
	}
	wg.Wait()
	for _, r := range answers {
		switch {
		case r.Allowed && len(r.Warnings) > 0:
			unjudged++
		case r.Allowed:
			admitted++
		case r.Result.Code == http.StatusTooManyRequests && r.Result.Details.RetryAfterSeconds > 0:
			tooMany++
		default:
			t.Errorf("%+v", r)
		}
	}
	return admitted, unjudged, tooMany
}

// TestHangingJudges has judges that take all their time and don't answer. That is an
// outage, for every request of a user who sends several.
func TestHangingJudges(t *testing.T) {
	h := handlerWith(t, hang(300*time.Millisecond), Limits{4, 1000, 1000}, rule("r", nil, ""))
	h.maxWait, h.patience = 800*time.Millisecond, 400*time.Millisecond
	admitted, unjudged, tooMany := many(t, h, "jane", 40)
	if unjudged != 40 {
		t.Errorf("%d admitted, %d unjudged, %d too many", admitted, unjudged, tooMany)
	}
}

// TestFlood has judges that answer. Whoever sends more than their share gets nothing
// admitted by it, and others don't notice.
func TestFlood(t *testing.T) {
	h := handlerWith(t, complyAfter(200*time.Millisecond), Limits{4, 1000, 1000}, rule("r", nil, ""))
	h.maxWait, h.patience = 700*time.Millisecond, 350*time.Millisecond
	var wg sync.WaitGroup
	wg.Go(func() {
		admitted, unjudged, tooMany := many(t, h, "jane", 60)
		if unjudged != 0 || admitted < 8 || tooMany < 20 {
			t.Errorf("jane: %d admitted, %d unjudged, %d too many", admitted, unjudged, tooMany)
		}
	})
	wg.Go(func() {
		time.Sleep(50 * time.Millisecond)
		if admitted, _, _ := many(t, h, "joe", 4); admitted != 4 {
			t.Errorf("joe: %d admitted", admitted)
		}
	})
	wg.Wait()
}

// TestOneOutageIsNotMany: a few manifests without an answer don't let a flood through.
func TestOneOutageIsNotMany(t *testing.T) {
	var calls atomic.Int32
	h := handlerWith(t, func(ctx context.Context, r judge.ScoreRequest) (float64, error) {
		if calls.Add(1)%8 == 0 {
			return hang(200*time.Millisecond)(ctx, r)
		}
		return complyAfter(200*time.Millisecond)(ctx, r)
	}, Limits{4, 1000, 1000}, rule("r", nil, ""))
	h.maxWait, h.patience = 700*time.Millisecond, 350*time.Millisecond
	if admitted, unjudged, tooMany := many(t, h, "jane", 60); tooMany < 20 || unjudged > 5 {
		t.Errorf("%d admitted, %d unjudged, %d too many", admitted, unjudged, tooMany)
	}
}

// TestOutagesAreFree: what the judges didn't answer doesn't use up a share.
func TestOutagesAreFree(t *testing.T) {
	down := true
	h := handlerWith(t, func(context.Context, judge.ScoreRequest) (float64, error) {
		if down {
			return 0, &judge.Error{Reason: judge.ReasonUnavailable, Message: "down"}
		}
		return 1, nil
	}, Limits{1, 0.001, 2}, rule("r", nil, ""))
	for range 3 {
		if admitted, unjudged, tooMany := many(t, h, "jane", 2); unjudged != 2 {
			t.Errorf("%d admitted, %d unjudged, %d too many", admitted, unjudged, tooMany)
		}
	}
	down = false
	if admitted, _, tooMany := many(t, h, "jane", 3); admitted != 2 || tooMany != 1 {
		t.Errorf("%d admitted, %d too many", admitted, tooMany)
	}
}

// TestBothEntries: the API server sends a request to both entries, which must count once.
func TestBothEntries(t *testing.T) {
	h := handlerWith(t, complyAfter(100*time.Millisecond), Limits{1, 0.001, 1}, rule("r", blocking(), ""))
	var wg sync.WaitGroup
	for _, path := range []string{rulesPath, blockingPath} {
		wg.Go(func() {
			if r := send(t, h, call{path: path}.request()); !r.Allowed {
				t.Errorf("%s: %+v", path, r)
			}
		})
	}
	wg.Wait()
	expectDenial(t, "the next one", send(t, h, call{object: configMapJSON(`"a":"b"`)}.request()), http.StatusTooManyRequests, "Try again")
}

// allocated returns the memory that a request takes, including what is garbage soon.
func allocated(use func()) int64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	use()
	runtime.ReadMemStats(&after)
	return int64(after.TotalAlloc - before.TotalAlloc)
}

// TestMemory compares what requests reserve with what they take. Garbage counts, because
// the collector may not have run.
func TestMemory(t *testing.T) {
	h := handlerWith(t, complyAfter(0), Limits{4, 1000, 1000}, rule("r", nil, ""))
	repeat := func(format string, bytes int) string {
		var b strings.Builder
		for i := 0; b.Len() < bytes; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, format, i)
		}
		return b.String()
	}
	for _, size := range []int{1 << 10, 10 << 10, 60 << 10, 120 << 10, 255 << 10, 3 << 20} {
		for name, data := range map[string]string{
			"small keys":   repeat(`"k%d":""`, size),
			"lists":        `"a":[` + repeat(`[%d]`, size) + `]`,
			"numbers":      `"a":[` + repeat(`%d`, size) + `]`,
			"small values": repeat(`"some-key-%d":"some value"`, size),
			"one string":   `"a":"` + strings.Repeat("x", size) + `"`,
			"secrets":      repeat(`"password%d":"x"`, size),
		} {
			r := call{object: configMapJSON(data)}.request()
			want := workBytes(r.ContentLength)
			if got := allocated(func() { send(t, h, r) }); got > want {
				t.Errorf("%s, %d KiB: takes %d KiB, reserves %d KiB", name, size>>10, got>>10, want>>10)
			} else {
				t.Logf("%s, %d KiB: takes %d KiB, reserves %d KiB", name, size>>10, got>>10, want>>10)
			}
		}
	}
}

func TestPool(t *testing.T) {
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	p := newPool(10, 6)
	jane := p.acquire(t.Context(), "jane", 100) // all of a share
	if jane == nil || p.acquire(ended, "jane", 1) != nil {
		t.Fatal("jane has more than a share")
	}
	joe := p.acquire(t.Context(), "joe", 4)
	if joe == nil {
		t.Fatal("joe has to wait")
	}
	if p.acquire(ended, "ann", 1) != nil || p.waiting.Len() != 0 {
		t.Fatal("there was more than there is")
	}
	granted := make(chan func())
	for _, user := range []string{"jane", "ann"} { // jane has to wait longer, but not ann
		go func() { granted <- p.acquire(t.Context(), user, 3) }()
	}
	for {
		p.mu.Lock()
		waiting := p.waiting.Len()
		p.mu.Unlock()
		if waiting == 2 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	joe()
	joe() // only counts once
	ann := <-granted
	jane()
	(<-granted)()
	ann()
	if p.used != 0 || len(p.byUser) != 0 {
		t.Errorf("%d is in use", p.used)
	}
}

type slowDiscovery struct {
	discovery.DiscoveryInterface
	calls   atomic.Int32
	proceed chan struct{}
}

func (d *slowDiscovery) ServerGroupsAndResources() ([]*metav1.APIGroup, []*metav1.APIResourceList, error) {
	d.calls.Add(1)
	<-d.proceed
	return nil, nil, errors.New("down")
}

// TestFailingDiscovery: requests for unknown kinds don't wait for it one after another.
func TestFailingDiscovery(t *testing.T) {
	d := &slowDiscovery{proceed: make(chan struct{})}
	c := &kindCache{discovery: d, log: logr.Discard()}
	started := time.Now()
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, ok := c.find(t.Context(), schema.GroupVersionKind{Group: "x", Version: "v1", Kind: "X"}, schema.GroupResource{Group: "x", Resource: "x"}); ok {
				t.Error("found")
			}
		})
	}
	wg.Wait()
	if took := time.Since(started); took > maxKindWait+time.Second || d.calls.Load() != 1 {
		t.Errorf("it took %s and %d calls", took, d.calls.Load())
	}
	close(d.proceed)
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

func TestShares(t *testing.T) {
	name := func(username, namespace string) string {
		r := &admissionv1.AdmissionRequest{Namespace: namespace}
		r.UserInfo.Username = username
		name, serviceAccounts := shareOf(r)
		if serviceAccounts != strings.HasPrefix(username, "system:serviceaccount:a:") {
			t.Errorf("%s: %v", username, serviceAccounts)
		}
		return name
	}
	if name("system:serviceaccount:a:x", "p") != name("system:serviceaccount:a:y", "q") {
		t.Error("service accounts of a namespace have several shares")
	}
	const controller = "system:serviceaccount:kube-system:replicaset-controller"
	if name(controller, "p") == name(controller, "q") || name("jane", "p") == name("joe", "p") {
		t.Error("shares are mixed up")
	}

	l := newLimiter(Limits{1, 1, 5}, Limits{2, 1, 5})
	request := &admissionv1.AdmissionRequest{}
	request.UserInfo.Username = "system:serviceaccount:a:x"
	if s := l.join(request); cap(s.slots) != 2 {
		t.Errorf("service accounts have %d slots", cap(s.slots))
	}
	request.UserInfo.Username = "jane"
	jane := l.join(request)
	request.UserInfo.Username = "joe"
	joe := l.join(request)
	joe.bucket.take(t.Context())
	l.leave(joe)
	l.leave(jane)
	l.sweep()
	if len(l.shares) != 2 || l.shares["user jane"] != nil {
		t.Errorf("%d shares are left, want the one in use and the one that isn't full", len(l.shares))
	}
}
