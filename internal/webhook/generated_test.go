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
	"flag"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	admissionv1 "k8s.io/api/admission/v1"

	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/judge/jev"
)

var (
	firstSeed = flag.Uint64("first-seed", 1, "seed of the first sequence of TestGenerated")
	seeds     = flag.Uint64("seeds", 300, "number of sequences of TestGenerated")
)

// What these manifests say decides what the judges do when they work.
const (
	complying = "complying"
	violation = "a-violation"
	thinking  = "endless-thinking" // a violation that the LLM needs too long for
	confusing = "confusing"        // a violation for which the LLM's answer is unusable
)

// world has judges with the real limits, in a time that only passes when everybody waits.
type world struct {
	// modelDown and llmDown say whether a judge is down now, and whether it then hangs.
	modelDown, llmDown func() (down, hangs bool)
	modelTime, llmTime time.Duration
	// modelQuota and llmQuota are how many requests a provider answers in ten seconds, 0 for
	// all. The others are refused, as with HTTP status 429.
	modelQuota, llmQuota int

	mu     sync.Mutex
	asked  []string                        // the manifests
	failed []string                        // those for which a judge was down
	recent map[judge.Component][]time.Time // the requests that count for the quota
	// limited counts those that were refused because of it.
	limited int
}

func up() (down, hangs bool) { return false, false }

func newWorld() *world {
	return &world{modelDown: up, llmDown: up, modelTime: 200 * time.Millisecond, llmTime: 1200 * time.Millisecond}
}

func (*world) ID() string { return "world" }

// overQuota counts a request, or refuses it.
func (w *world) overQuota(component judge.Component) bool {
	quota := w.llmQuota
	if component == judge.ComponentDecisionModel {
		quota = w.modelQuota
	}
	if quota == 0 {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	recent := slices.DeleteFunc(w.recent[component], func(at time.Time) bool { return time.Since(at) >= 10*time.Second })
	over := len(recent) >= quota
	if over {
		w.limited++
	} else {
		recent = append(recent, time.Now())
	}
	if w.recent == nil {
		w.recent = map[judge.Component][]time.Time{}
	}
	w.recent[component] = recent
	return over
}

// call takes the time that a judge needs, up to its limit.
func (w *world) call(ctx context.Context, component judge.Component, manifest string, needs, limit time.Duration, state func() (bool, bool)) error {
	down, hangs := state()
	if down {
		needs = 10 * time.Millisecond
		if hangs {
			needs = time.Hour
		}
	}
	if !down && w.overQuota(component) {
		time.Sleep(50 * time.Millisecond)
		return &judge.Error{Reason: judge.ReasonRateLimited, Message: "HTTP status 429"}
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	var err error
	select {
	case <-time.After(needs):
		if down {
			err = &judge.Error{Reason: judge.ReasonUnavailable, Message: "HTTP status 503"}
		}
	case <-ctx.Done():
		err = &judge.Error{Reason: judge.ReasonTimeout, Message: "no answer in time"}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.asked = append(w.asked, manifest)
	if down {
		w.failed = append(w.failed, manifest)
	}
	return err
}

func (w *world) Score(ctx context.Context, r judge.ScoreRequest) (judge.ScoreResponse, error) {
	if err := w.call(ctx, judge.ComponentDecisionModel, r.Manifest, w.modelTime, 5*time.Second, w.modelDown); err != nil {
		return judge.ScoreResponse{}, err
	}
	score := 0.1
	if strings.Contains(r.Manifest, complying) {
		score = 0.9
	}
	response := judge.ScoreResponse{Scores: map[string]float64{}}
	for _, rule := range r.Rules {
		response.Scores[rule.ID] = score
	}
	return response, nil
}

func (w *world) Review(ctx context.Context, r judge.ReviewRequest) (judge.ReviewResponse, error) {
	needs := w.llmTime
	if strings.Contains(r.Manifest, thinking) {
		needs = time.Hour
	}
	if err := w.call(ctx, judge.ComponentLLM, r.Manifest, needs, 18*time.Second, w.llmDown); err != nil {
		return judge.ReviewResponse{}, err
	}
	if strings.Contains(r.Manifest, confusing) {
		return judge.ReviewResponse{}, nil
	}
	return scorer(nil).Review(ctx, r)
}

// attempt is a request and its answer.
type attempt struct {
	call
	manifest   string
	after      time.Duration // since the beginning
	cancel     time.Duration // 0 if it isn't canceled
	start, end time.Time
	answer     *admissionv1.AdmissionResponse
}

// play sends the requests, waits for the answers and checks that nothing stays behind.
func play(t *testing.T, h *admissionHandler, attempts []*attempt) {
	t.Helper()
	var wg sync.WaitGroup
	for _, a := range attempts {
		a.object = configMapJSON(fmt.Sprintf(`"note":%q`, a.manifest))
		wg.Go(func() {
			time.Sleep(a.after)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if a.cancel > 0 {
				defer time.AfterFunc(a.cancel, cancel).Stop()
			}
			a.start = time.Now()
			a.answer = send(t, h, a.request().WithContext(ctx))
			a.end = time.Now()
		})
	}
	wg.Wait()
	time.Sleep(time.Minute) // judgments can go on
	synctest.Wait()
	if h.work.used != 0 || h.held.used != 0 || h.work.waiting.Len() != 0 || len(h.joint.running)+len(h.warner.slots) != 0 {
		t.Errorf("memory %d and %d, %d judgments", h.work.used, h.held.used, len(h.joint.running)+len(h.warner.slots))
	}
	for name, s := range h.limits.shares {
		if s.users != 0 || len(s.slots) != 0 {
			t.Errorf("%s: %d users, %d slots", name, s.users, len(s.slots))
		}
	}
}

func (a *attempt) String() string {
	return fmt.Sprintf("%s by %s after %s, timeout %s, canceled after %s: allowed %v after %s, %v %q",
		a.manifest, a.username, a.after, a.timeout, a.cancel, a.answer.Allowed, a.end.Sub(a.start), a.answer.Result, a.answer.Warnings)
}

// isIn reports whether the manifest is one of those that the judges were sent.
func (a *attempt) isIn(sent []string) bool {
	return slices.ContainsFunc(sent, func(manifest string) bool { return strings.Contains(manifest, a.manifest+"\n") })
}

// unjudged reports whether it was admitted with a warning that has the text.
func (a *attempt) unjudged(text string) bool {
	return a.answer.Allowed && strings.Contains(strings.Join(a.answer.Warnings, "\n"), text)
}

// denied reports whether it was denied with one of the codes.
func (a *attempt) denied(codes ...int32) bool {
	return !a.answer.Allowed && slices.Contains(codes, a.answer.Result.Code)
}

// TestDroppedDuplicate sends a violation twice and drops the first request, while the
// judges work and while it waits for a slot.
func TestDroppedDuplicate(t *testing.T) {
	const ms = time.Millisecond
	for name, before := range map[string]int{"while it is judged": 0, "while it waits": 8} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newWorld()
				h := handlerFor(t, judge.Config{DecisionModel: w, LLM: w}, Limits{4, 10, 100}, rule("r", nil, ""))
				first, second := &attempt{manifest: violation, after: 10 * ms, cancel: 500 * ms}, &attempt{manifest: violation, after: 210 * ms}
				attempts := append(make([]*attempt, 0, 2+before), first, second)
				for i := range before {
					attempts = append(attempts, &attempt{manifest: fmt.Sprint(violation, i)})
				}
				play(t, h, attempts)
				if !first.unjudged("canceled") || !second.denied(http.StatusForbidden) ||
					!strings.Contains(second.answer.Result.Message, "violates 1 rule") {
					t.Errorf("%s\n%s", first, second)
				}
				if len(w.asked) != 2*(before+1) {
					t.Errorf("%d calls", len(w.asked))
				}
			})
		})
	}
}

// TestSlowReviews has a user whose manifests keep the LLM busy. That takes only their own
// share of the judges.
func TestSlowReviews(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newWorld()
		h := handlerFor(t, judge.Config{DecisionModel: w, LLM: w, MaxConcurrent: 64}, Limits{4, 10, 100}, rule("r", nil, ""))
		slow, others := make([]*attempt, 0, 12), make([]*attempt, 0, 3)
		for i := range 12 {
			slow = append(slow, &attempt{username: "mallory", manifest: fmt.Sprint(thinking, i)})
		}
		for i := range 3 {
			others = append(others, &attempt{manifest: fmt.Sprint(violation, i), after: time.Second})
		}
		play(t, h, slices.Concat(slow, others))
		for _, a := range others {
			if !a.denied(http.StatusForbidden) {
				t.Error(a)
			}
		}
		for _, a := range slow {
			if !a.unjudged("without being judged") {
				t.Error(a)
			}
		}
	})
}

// TestQuota has more to judge than a provider answers. What is over its limit is admitted
// with a warning, or rejected by a rule that blocks.
func TestQuota(t *testing.T) {
	for name, set := range map[string]func(*world){
		"decision model": func(w *world) { w.modelQuota = 5 },
		"LLM":            func(w *world) { w.llmQuota = 5 },
	} {
		for _, blocks := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, blocks: %v", name, blocks), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					w := newWorld()
					set(w)
					r := rule("r", nil, "")
					if blocks {
						r = rule("r", blocking(), "")
					}
					h := handlerFor(t, judge.Config{DecisionModel: w, LLM: w}, Limits{4, 100, 100}, r)
					attempts := make([]*attempt, 0, 60)
					for i := range 60 {
						attempts = append(attempts, &attempt{username: fmt.Sprint("user", i%3), manifest: fmt.Sprint(violation, i)})
					}
					play(t, h, attempts)
					limited := 0
					for _, a := range attempts {
						switch {
						case a.denied(http.StatusForbidden):
						case !blocks && a.unjudged("rate limit"), blocks && a.denied(http.StatusTooManyRequests) &&
							strings.Contains(a.answer.Result.Message, "rate limit") && a.answer.Result.Details.RetryAfterSeconds >= retryLimited:
							limited++
						default:
							t.Error(a)
						}
					}
					if limited < 20 || limited == len(attempts) {
						t.Errorf("%d were over the limit", limited)
					}
				})
			})
		}
	}
}

// provider is Jev with a limit of 600 requests per minute, which also counts what it refuses.
type provider struct {
	retryAfter string

	mu     sync.Mutex
	recent []time.Time
}

func (p *provider) RoundTrip(*http.Request) (*http.Response, error) {
	time.Sleep(50 * time.Millisecond)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.recent = slices.DeleteFunc(p.recent, func(at time.Time) bool { return time.Since(at) >= time.Minute })
	p.recent = append(p.recent, time.Now())
	answer := httptest.NewRecorder()
	if len(p.recent) > 600 {
		if p.retryAfter != "" {
			answer.Header().Set("Retry-After", p.retryAfter)
		}
		answer.WriteHeader(http.StatusTooManyRequests)
	} else {
		_, _ = answer.WriteString(`{"answers": {"R1": {"type": "noul", "noul": 0.9}}}`)
	}
	return answer.Result(), nil
}

// TestQuotaRecovers has a user who sends again at once, whatever the answer is. Their share has
// to stop them, so that those of others are judged again although refused requests count too.
func TestQuotaRecovers(t *testing.T) {
	t.Setenv(jev.KeyEnv, "test-key-value")
	for name, retryAfter := range map[string]string{"the provider doesn't say when": "", "it says when": "1"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				model, err := jev.New(jev.Config{Transport: &provider{retryAfter: retryAfter}})
				if err != nil {
					t.Fatal(err)
				}
				h := handlerFor(t, judge.Config{DecisionModel: model, LLM: newWorld(), MaxConcurrent: 64}, Limits{4, 2, 500}, rule("r", nil, ""))
				const lasts, recovered = 5 * time.Minute, 3 * time.Minute
				begin := time.Now()
				isJudged := func(username string, i int) bool {
					return len(send(t, h, call{username: username, object: configMapJSON(fmt.Sprintf(`"note":"%s %d"`, username, i))}.request()).Warnings) == 0
				}
				var wg sync.WaitGroup
				for user := range 8 {
					wg.Go(func() {
						for i := user; time.Since(begin) < lasts; i += 8 {
							isJudged("mallory", i)
							time.Sleep(200 * time.Millisecond)
						}
					})
				}
				before, after := 0, 0
				for i := 0; time.Since(begin) < lasts; i++ {
					at := time.Since(begin)
					if !isJudged(userJane, i) {
						if at < recovered {
							before++
						} else {
							after++
						}
					}
					time.Sleep(3 * time.Second)
				}
				wg.Wait()
				if before == 0 || after > 0 {
					t.Errorf("%d manifests of somebody else weren't judged at first, and %d after %s", before, after, recovered)
				}
			})
		})
	}
}

// TestFullEngine has more to judge than the judges can do, for many users.
func TestFullEngine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newWorld()
		w.llmTime = 3 * time.Second
		h := handlerFor(t, judge.Config{DecisionModel: w, LLM: w, MaxConcurrent: 2}, Limits{4, 10, 100}, rule("r", nil, ""))
		attempts := make([]*attempt, 0, 40)
		for i := range 40 {
			attempts = append(attempts, &attempt{username: fmt.Sprint("user", i), manifest: fmt.Sprint(violation, i)})
		}
		play(t, h, attempts)
		waited := 0
		for _, a := range attempts {
			if a.unjudged("in time") {
				waited++
			} else if !a.denied(http.StatusForbidden) {
				t.Error(a)
			}
		}
		if waited < 10 || waited > 30 {
			t.Errorf("%d waited for too long", waited)
		}
	})
}

// seen counts what the sequences of TestGenerated led to.
type seen struct{ complied, rejected, unjudged, blocked, limited, warned atomic.Int32 }

// TestGenerated sends random sequences of requests. Whatever happens, by default only a
// violation that the judges found is rejected, and what is admitted without being judged has a
// warning with a reason that is true. A rule that blocks lets in only what complies.
func TestGenerated(t *testing.T) {
	var all seen
	for seed := *firstSeed; seed < *firstSeed+*seeds; seed++ {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { generated(t, seed, &all) })
		})
	}
	t.Logf("%d complied, %d violations were rejected, %d were admitted without being judged and %d blocked; %d requests were over a quota; %d warnings",
		all.complied.Load(), all.rejected.Load(), all.unjudged.Load(), all.blocked.Load(), all.limited.Load(), all.warned.Load())
	if *seeds >= 100 && min(all.complied.Load(), all.rejected.Load(), all.unjudged.Load(), all.blocked.Load(), all.limited.Load(), all.warned.Load()) < 100 {
		t.Error("the sequences test too little")
	}
}

func generated(t *testing.T, seed uint64, all *seen) {
	random := rand.New(rand.NewPCG(seed, 0))
	between := func(low, high time.Duration) time.Duration {
		return low + time.Duration(random.Int64N(int64(high-low)))
	}
	pick := func(values ...string) string { return values[random.IntN(len(values))] }

	w, begin := newWorld(), time.Now()
	w.modelTime, w.llmTime = between(50*time.Millisecond, time.Second), between(200*time.Millisecond, 8*time.Second)
	outage := func(chance float64) func() (bool, bool) {
		if random.Float64() >= chance {
			return up
		}
		from := between(0, 30*time.Second)
		to, hangs := from+between(time.Second, 40*time.Second), random.IntN(2) == 0
		return func() (bool, bool) {
			now := time.Since(begin)
			return now >= from && now < to, hangs
		}
	}
	w.modelDown, w.llmDown = outage(0.3), outage(0.3)
	if quota := rand.New(rand.NewPCG(seed, 1)); quota.IntN(3) == 0 {
		w.modelQuota, w.llmQuota = quota.IntN(20), quota.IntN(10)
	}

	blocks := random.IntN(4) == 0
	enforced := rule("r", nil, "")
	if blocks {
		enforced = rule("r", blocking(), "")
	}
	limits := Limits{Concurrency: 1 + random.IntN(4), Rate: 0.5 + 5*random.Float64(), Burst: 1 + random.IntN(60)}
	slots := 1 + random.IntN(12)
	h := handlerFor(t, judge.Config{DecisionModel: w, LLM: w, MaxConcurrent: slots}, limits, enforced, auditing("audited"))

	requests := 5 + random.IntN(60)
	attempts := make([]*attempt, 0, requests)
	users, spread := 1+random.IntN(5), between(time.Second, 40*time.Second)
	for i := range requests {
		a := &attempt{
			username: fmt.Sprint("user", random.IntN(users)),
			timeout:  pick("30s", "30s", "30s", "30s", "10s", "2s"),
			path:     pick(rulesPath, rulesPath, blockingPath),
			manifest: fmt.Sprint(pick(complying, violation, violation, thinking, confusing), i),
			after:    between(0, spread),
		}
		if len(attempts) > 0 && random.IntN(3) == 0 { // again, or at almost the same time
			same := attempts[random.IntN(len(attempts))]
			a.manifest, a.username = same.manifest, same.username
			if random.IntN(3) > 0 {
				a.after = same.after + between(0, 2*time.Second)
			}
		}
		if random.IntN(4) == 0 {
			a.cancel = between(time.Millisecond, 25*time.Second)
		}
		attempts = append(attempts, a)
	}
	// The API server asks for warnings at the same time.
	asides, others := make([]*attempt, 0, requests), rand.New(rand.NewPCG(seed, 2))
	for _, a := range attempts {
		if others.IntN(2) == 0 {
			aside := *a
			aside.path, aside.timeout = warningPath, "5s"
			asides = append(asides, &aside)
		}
	}
	play(t, h, slices.Concat(attempts, asides))
	checkWarnings(t, asides, all)
	all.limited.Add(int32(w.limited))

	byAuthor, begun := map[string]int{}, map[string]time.Time{}
	for _, a := range attempts {
		byAuthor[a.username]++
		// Identical manifests share a judgment, and the time for it.
		if first, ok := begun[a.manifest]; !ok || a.start.Before(first) {
			begun[a.manifest] = a.start
		}
	}
	for _, a := range attempts {
		warnings := strings.Join(a.answer.Warnings, "\n")
		mayComply := strings.Contains(a.manifest, complying)
		switch {
		case a.denied(http.StatusForbidden) && strings.Contains(a.answer.Result.Message, "violates"):
			all.rejected.Add(1)
			if !strings.Contains(a.manifest, violation) {
				t.Errorf("the judges didn't say so: %s", a)
			}
		case !a.answer.Allowed:
			all.blocked.Add(1)
			if !blocks || !strings.Contains(a.answer.Result.Message, "couldn't judge") {
				t.Errorf("nothing says that it violates the rule: %s", a)
			}
		case warnings == "":
			// The entry for blocking doesn't warn.
			if !mayComply && (blocks || a.path != blockingPath) {
				t.Errorf("nobody notices that it wasn't judged: %s", a)
			}
			all.complied.Add(1)
		default:
			all.unjudged.Add(1)
			if blocks {
				t.Errorf("the rule blocks: %s", a)
			}
			if reason := untrue(a, w, begun[a.manifest], 2*byAuthor[a.username] > limits.Burst); reason != "" {
				t.Errorf("the reason isn't true (%s): %s", reason, a)
			}
		}
	}
}

// checkWarnings: rules in Audit mode never reject, never keep anybody waiting for long, and
// warn only about what the judges found.
func checkWarnings(t *testing.T, asides []*attempt, all *seen) {
	t.Helper()
	for _, a := range asides {
		warnings := strings.Join(a.answer.Warnings, "\n")
		if !a.answer.Allowed || a.end.Sub(a.start) >= warnTimeout || strings.Contains(warnings, "without being judged") {
			t.Errorf("a rule in Audit mode did more than warn: %s", a)
		}
		if warnings != "" {
			all.warned.Add(1)
			if !strings.Contains(a.manifest, violation) || !strings.Contains(warnings, `violates rule "audited"`) {
				t.Errorf("the judges didn't say so: %s", a)
			}
		}
	}
}

// untrue returns what a warning says if it can't be the reason. begun is when the first of
// those with the same manifest was sent.
func untrue(a *attempt, w *world, begun time.Time, overBurst bool) string {
	warnings := strings.Join(a.answer.Warnings, "\n")
	for text, isTrue := range map[string]bool{
		"in time":               a.end.Sub(begun) >= maxWait || overBurst,
		"timeout is too short":  a.timeout != "30s",
		"canceled":              a.cancel > 0,
		"rate limit":            w.limited > 0,
		"no usable answer":      strings.Contains(a.manifest, confusing),
		"the decision model di": a.isIn(w.failed),
		"the LLM didn't answer": a.isIn(w.failed) || strings.Contains(a.manifest, thinking) && a.isIn(w.asked),
	} {
		if strings.Contains(warnings, text) && !isTrue {
			return text
		}
	}
	return ""
}
