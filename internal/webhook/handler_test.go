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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-logr/logr"
	admissionv1 "k8s.io/api/admission/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllertest"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/match"
)

const (
	configMapResource = "configmaps"
	exemptedNS        = "prod" // where call says that requests are
	userJane          = "jane"
	kubeSystem        = "kube-system"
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
	return handlerFor(t, judge.Config{DecisionModel: judges, LLM: judges, MaxConcurrent: 64}, limits, objects...)
}

func handlerFor(t *testing.T, config judge.Config, limits Limits, objects ...client.Object) *admissionHandler {
	t.Helper()
	engine, err := judge.New(config)
	if err != nil {
		t.Fatal(err)
	}
	h := newHandler(limits, limits, logr.Discard())
	h.reader, h.engine = fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build(), engine
	h.kinds, h.ownNamespace = &kindCache{log: logr.Discard()}, ownNamespace
	h.exemptions.synced = func() bool { return true }
	for _, object := range objects {
		h.exemptions.set(object)
	}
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
	set(&c.username, userJane)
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

func expectUnjudged(t *testing.T, what string, r *admissionv1.AdmissionResponse, text string) {
	t.Helper()
	if warnings := strings.Join(r.Warnings, "\n"); !r.Allowed || !strings.Contains(warnings, "without being judged") || !strings.Contains(warnings, text) {
		t.Errorf("%s: %+v", what, r)
	}
}

// TestRequests checks requests that the API server wouldn't send, and those that can't
// be read. The API server would admit after an error, without telling anybody.
func TestRequests(t *testing.T) {
	h := handlerWith(t, complyAfter(0), Limits{4, 10, 100}, rule("r", nil, ""))
	blocks := handlerWith(t, complyAfter(0), Limits{4, 10, 100}, rule("r", blocking(), ""))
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
		// Not even the rules are known. The entry for blocking gets nothing that no rule blocks.
		expectUnjudged(t, name, send(t, h, httptest.NewRequest(http.MethodPost, rulesPath, strings.NewReader(body))), "")
		expectDenial(t, name, send(t, h, httptest.NewRequest(http.MethodPost, blockingPath, strings.NewReader(body))), http.StatusForbidden, "couldn't judge it")
	}
	for name, object := range map[string]string{
		"as deep as the API server accepts": nested(9_900), "deeper": nested(20_000), "deep enough": nested(1_100),
		"no object": `null`, "a list": `[]`, "broken": `{"a":}`,
		"too big": configMapJSON(`"a":"` + strings.Repeat("x", maxBody) + `"`),
	} {
		expectUnjudged(t, name, send(t, h, call{object: object}.request()), `rule "r"`)
		expectDenial(t, name, send(t, blocks, call{object: object}.request()), http.StatusForbidden, "couldn't judge it")
	}
	if r := send(t, h, call{object: nested(500)}.request()); !r.Allowed {
		t.Errorf("a normal manifest: %+v", r)
	}
	if h.work.used != 0 || h.held.used != 0 || len(h.work.byUser) != 0 {
		t.Error("memory isn't given back")
	}
}

// TestMistakes: after a panic there is an answer too, and it doesn't quote the manifest.
func TestMistakes(t *testing.T) {
	panics := func(context.Context, judge.ScoreRequest) (float64, error) { panic("hunter2") }
	expectUnjudged(t, "in a judge", send(t, handlerWith(t, panics, Limits{4, 10, 100}, rule("r", nil, "")), call{}.request()), "dot-policy failed")
	expectDenial(t, "in a judge", send(t, handlerWith(t, panics, Limits{4, 10, 100}, rule("r", blocking(), "")), call{}.request()),
		http.StatusInternalServerError, "dot-policy failed")

	// Nobody can tell what is behind a mistake in the code that decides.
	h := handlerWith(t, func(context.Context, judge.ScoreRequest) (float64, error) { return 0, errors.New("down") }, Limits{4, 10, 100}, rule("r", nil, ""))
	h.unjudged = func([]*policyv1alpha1.Rule) { panic("hunter2") }
	r := send(t, h, call{}.request())
	expectUnjudged(t, "in the webhook", r, "dot-policy failed")
	if strings.Contains(strings.Join(r.Warnings, ""), "hunter2") || len(h.joint.running) != 0 {
		t.Errorf("warnings = %q, %d are running", r.Warnings, len(h.joint.running))
	}
	expectDenial(t, "in the webhook", send(t, h, call{path: blockingPath}.request()), http.StatusInternalServerError, "dot-policy failed")

	h.reader = interceptor.NewClient(h.reader.(client.WithWatch), interceptor.Funcs{
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			return errors.New("no cache")
		},
	})
	expectUnjudged(t, "without rules", send(t, h, call{}.request()), "dot-policy failed")
	expectDenial(t, "without rules", send(t, h, call{path: blockingPath}.request()), http.StatusInternalServerError, "dot-policy failed")

	// The rules are known, but not whether there is an exemption.
	for name, r := range map[string]*policyv1alpha1.Rule{"by default": rule("r", nil, ""), "with Block": rule("r", blocking(), "")} {
		h := handlerWith(t, complyAfter(0), Limits{4, 10, 100}, r)
		h.exemptions.synced = func() bool { return false }
		answer := send(t, h, call{timeout: "1s"}.request())
		if !blocksOnFailure(r) {
			expectUnjudged(t, name, answer, `rule "r"`)
		} else {
			expectDenial(t, name, answer, http.StatusInternalServerError, `Rule "r"`)
		}
	}
}

// TestBigObjects: whoever cleans up must not be stopped by the size of what is there.
func TestBigObjects(t *testing.T) {
	const update, exempted = string(updateOperation), "exempted"
	exemption := &policyv1alpha1.Exemption{Name: "e", Namespace: exemptedNS, Spec: policyv1alpha1.ExemptionSpec{
		Rules: []string{"r"}, Reason: "r", Resources: []policyv1alpha1.ExemptedResource{{Resource: configMapResource, Name: exempted}},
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
	expectUnjudged(t, "something else changes", send(t, h, call{
		operation: update, old: deleted(`["a"]`, big), object: deleted(`[]`, big+`,"b":"c"`),
	}.request()), "too big to judge")
}

// TestShortTimeout: whoever is told to try again with a longer timeout finds the answer.
func TestShortTimeout(t *testing.T) {
	var asked atomic.Int32
	h := handlerWith(t, func(ctx context.Context, r judge.ScoreRequest) (float64, error) {
		asked.Add(1)
		return complyAfter(1500*time.Millisecond)(ctx, r)
	}, Limits{4, 10, 100}, rule("r", blocking(), ""))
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
func many(t *testing.T, h *admissionHandler, username string, requests int) (judged, unjudged int) {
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
		case !r.Allowed:
			t.Errorf("%+v", r)
		case len(r.Warnings) > 0:
			unjudged++
		default:
			judged++
		}
	}
	return judged, unjudged
}

// TestHangingJudges has judges that take all their time and don't answer. Everybody gets an
// answer in time.
func TestHangingJudges(t *testing.T) {
	h := handlerWith(t, hang(300*time.Millisecond), Limits{4, 1000, 1000}, rule("r", nil, ""))
	h.maxWait = 800 * time.Millisecond
	started := time.Now()
	if judged, unjudged := many(t, h, userJane, 40); unjudged != 40 {
		t.Errorf("%d judged, %d not", judged, unjudged)
	}
	if took := time.Since(started); took > 3*time.Second {
		t.Errorf("it took %s", took)
	}
}

// TestFlood: whoever sends more than their share takes nothing away from others, whose
// manifests are all judged.
func TestFlood(t *testing.T) {
	h := handlerWith(t, complyAfter(200*time.Millisecond), Limits{4, 1000, 1000}, rule("r", nil, ""))
	h.maxWait = 700 * time.Millisecond
	var wg sync.WaitGroup
	wg.Go(func() {
		if judged, unjudged := many(t, h, userJane, 60); judged < 8 || unjudged < 20 {
			t.Errorf("jane: %d judged, %d not", judged, unjudged)
		}
	})
	wg.Go(func() {
		time.Sleep(50 * time.Millisecond)
		if judged, _ := many(t, h, "joe", 4); judged != 4 {
			t.Errorf("joe: %d judged", judged)
		}
	})
	wg.Wait()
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
		if judged, unjudged := many(t, h, userJane, 2); unjudged != 2 {
			t.Errorf("%d judged, %d not", judged, unjudged)
		}
	}
	down = false
	if judged, unjudged := many(t, h, userJane, 3); judged != 2 || unjudged != 1 {
		t.Errorf("%d judged, %d not", judged, unjudged)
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

// TestManyFinalizers has an update that repeats a finalizer very often. Others wait for the
// memory that it holds.
func TestManyFinalizers(t *testing.T) {
	h := handlerWith(t, complyAfter(0), Limits{4, 10, 100}, rule("r", nil, ""))
	object := func(repeated int) string {
		var b strings.Builder
		for i := range 8000 {
			fmt.Fprintf(&b, `"x/%d",`, i)
		}
		b.WriteString(strings.Repeat(`"x/7999",`, repeated))
		return `{"kind":"ConfigMap","apiVersion":"v1","metadata":{"name":"x","deletionTimestamp":"2026-01-01T00:00:00Z","finalizers":[` +
			b.String() + `"y"]}}`
	}
	r := call{operation: string(updateOperation), old: object(0), object: object(180_000)}.request()
	started := time.Now()
	expectUnjudged(t, "repeated", send(t, h, r), "too big to judge")
	if took := time.Since(started); took > 2*time.Second { // it was four
		t.Errorf("it takes %s", took)
	}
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
	measure := func(name string, size int, c call) {
		t.Helper()
		r := c.request()
		want := workBytes(r.ContentLength)
		got := allocated(func() { send(t, h, r) })
		t.Logf("%s, %d KiB: takes %d KiB, reserves %d KiB", name, size>>10, got>>10, want>>10)
		if got > want {
			t.Error("that is too little")
		}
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
			measure(name, size, call{object: configMapJSON(data)})
		}
		// Of both objects, as much as the API server accepts.
		for name, format := range map[string]string{
			"finalizers": `{"kind":"X","apiVersion":"v1","metadata":{"deletionTimestamp":"x","finalizers":["a"%s]}}`,
			"fields":     `{"kind":"X","apiVersion":"v1"%s}`,
			"metadata":   `{"kind":"X","apiVersion":"v1","metadata":{"name":"x"%s}}`,
		} {
			item := `,"%d":0`
			if name == "finalizers" {
				item = `,"%d"`
			}
			old := fmt.Sprintf(format, strings.ReplaceAll(repeat(item, size), ",,", ","))
			measure(name, size, call{operation: string(updateOperation), old: old, object: strings.Replace(old, `"1"`, `"2"`, 1)})
		}
	}
}

// waitFor waits until so many wait for the pool.
func (p *pool) waitFor(claims int) {
	for {
		p.mu.Lock()
		waiting := p.waiting.Len()
		p.mu.Unlock()
		if waiting == claims {
			return
		}
		time.Sleep(time.Millisecond)
	}
}

func TestPool(t *testing.T) {
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	p := newPool(100, 50)
	// tryFor fails if the claim has to wait.
	tryFor := func(user string, bytes int64) func() {
		t.Helper()
		if release := p.acquire(ended, user, bytes); release != nil {
			return release
		}
		t.Fatalf("%s has to wait for %d", user, bytes)
		return nil
	}
	jane := tryFor(userJane, 1000) // all of a share
	if p.acquire(ended, userJane, 1) != nil || p.waiting.Len() != 0 {
		t.Fatal("jane has more than a share")
	}
	joe := tryFor("joe", 40)
	if p.acquire(ended, "ann", 11) != nil {
		t.Fatal("big claims use what is left for small ones")
	}

	granted := make(chan string, 10)
	releases := map[string]func(){}
	var mu sync.Mutex
	wait := func(name, user string, bytes int64) {
		waiting := p.waiting.Len()
		go func() {
			release := p.acquire(t.Context(), user, bytes)
			mu.Lock()
			defer mu.Unlock()
			releases[name] = release
			granted <- name
		}()
		p.waitFor(waiting + 1)
	}
	expect := func(names ...string) {
		t.Helper()
		got := make([]string, 0, len(names))
		for range names {
			got = append(got, <-granted)
		}
		if slices.Sort(got); !slices.Equal(got, names) {
			t.Errorf("%q have a turn, want %q", got, names)
		}
		if len(granted) > 0 {
			t.Errorf("%s has a turn too", <-granted)
		}
	}
	wait("big", "ann", 50)
	small := []func(){tryFor("bob", 5), tryFor("bob", 5)} // they pass the big one
	for i := range 3 {
		wait(fmt.Sprint("bob ", i), "bob", 10)
	}
	wait("carl", "carl", 10) // last, but he has nothing yet
	joe()
	joe() // only counts once
	expect("carl")
	small[0]()
	small[1]()
	expect("bob 0") // no more small ones while the big one waits
	jane()
	expect("big", "bob 1", "bob 2")
	for _, release := range releases {
		release()
	}
	if p.used != 0 || p.small != 0 || len(p.byUser) != 0 {
		t.Errorf("%d is in use", p.used)
	}
}

// TestPoolTurns: those who queue a lot don't stay ahead of those who come later, although
// they hold nothing at the moment when it is decided.
func TestPoolTurns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPool(100, 50)
		var mu sync.Mutex
		var turns []string
		var wg sync.WaitGroup
		use := func(user string) {
			wg.Go(func() {
				release := p.acquire(t.Context(), user, 50) // one at a time
				mu.Lock()
				turns = append(turns, user)
				mu.Unlock()
				time.Sleep(time.Second)
				release()
			})
			synctest.Wait()
		}
		for range 20 {
			use("a")
			use("b")
		}
		time.Sleep(time.Second / 2)
		use("late")
		use("late")
		wg.Wait()
		first := slices.Index(turns, "late")
		if second := first + 1 + slices.Index(turns[first+1:], "late"); first > 2 || second > 5 {
			t.Errorf("turns %d and %d of %q", first, second, turns)
		}

		// The record doesn't grow with everybody who was ever here.
		for i := range 1000 {
			p.acquire(t.Context(), fmt.Sprint("user ", i), 1)()
			time.Sleep(time.Second)
		}
		if n := len(p.lastTurn); n > 2*int(turnsKept/time.Second)+1 {
			t.Errorf("%d users are remembered", n)
		}
	})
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
	if name(controller, "p") == name(controller, "q") || name(userJane, "p") == name("joe", "p") {
		t.Error("shares are mixed up")
	}

	l := newLimiter(Limits{1, 1, 5}, Limits{2, 1, 5})
	request := &admissionv1.AdmissionRequest{}
	request.UserInfo.Username = "system:serviceaccount:a:x"
	if s := l.join(request); cap(s.slots) != 2 {
		t.Errorf("service accounts have %d slots", cap(s.slots))
	}
	request.UserInfo.Username = userJane
	jane := l.join(request)
	request.UserInfo.Username = "joe"
	joe := l.join(request)
	joe.bucket.take(t.Context(), time.Now)
	l.leave(joe)
	l.stay(jane) // a judgment goes on without the request
	l.leave(jane)
	if l.sweep(); l.shares["user jane"] != jane {
		t.Error("the share is removed although one of its judgments still runs")
	}
	l.leave(jane)
	l.sweep()
	if len(l.shares) != 2 || l.shares["user jane"] != nil {
		t.Errorf("%d shares are left, want the one in use and the one that isn't full", len(l.shares))
	}
}

// unreachable has no informers until the API server answers.
type unreachable struct {
	cache.Informers
	failures int
}

func (u *unreachable) GetInformer(context.Context, client.Object, ...cache.InformerGetOption) (cache.Informer, error) {
	if u.failures--; u.failures >= 0 {
		return nil, errors.New("connection refused")
	}
	return controllertest.NewFakeInformer(controllertest.Synced), nil
}

// TestUnreachableAPIServer: a manager that starts before the API server keeps trying.
func TestUnreachableAPIServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x := newExemptions()
		f := follower{x, &unreachable{failures: 300}, logr.Discard()}
		if f.NeedLeaderElection() {
			t.Error("only the leader knows the exemptions")
		}
		if err := f.Start(t.Context()); err != nil || !x.isSynced() {
			t.Errorf("err = %v, synced: %t", err, x.isSynced())
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		if err := (follower{newExemptions(), &unreachable{failures: 300}, logr.Discard()}).Start(ctx); err != nil {
			t.Errorf("stopping: %v", err)
		}
	})
}

// TestExemptionIndex checks that the index follows the cache, also when a deletion was missed
// and comes with an older object.
func TestExemptionIndex(t *testing.T) {
	exemption := func(resource string) *policyv1alpha1.Exemption {
		return &policyv1alpha1.Exemption{Name: "e", Namespace: exemptedNS, Spec: policyv1alpha1.ExemptionSpec{
			Rules: []string{"r"}, Resources: []policyv1alpha1.ExemptedResource{{Resource: configMapResource, Name: resource}},
		}}
	}
	x := newExemptions()
	expect := func(when, want string) {
		t.Helper()
		got := ""
		for _, name := range []string{"a", "b"} {
			if len(x.without([]*policyv1alpha1.Rule{rule("r", nil, "")}, match.Resource{Resource: configMapResource, Namespaced: true, Namespace: exemptedNS}, name, time.Now())) == 0 {
				got += name
			}
		}
		if got != want {
			t.Errorf("%s: %q is exempted, want %q", when, got, want)
		}
	}
	x.set(exemption("a"))
	expect("added", "a")
	x.set(exemption("b"))
	expect("changed", "b")
	x.remove(toolscache.DeletedFinalStateUnknown{Key: "prod/e", Obj: exemption("a")})
	expect("deleted", "")
	if len(x.index)+len(x.known) != 0 {
		t.Errorf("%d resources and %d exemptions are left", len(x.index), len(x.known))
	}

	ctx, cancel := context.WithTimeout(t.Context(), 2*syncCheck)
	defer cancel()
	if err := x.wait(ctx); err == nil {
		t.Error("exemptions that haven't been read yet count as missing")
	}
}
