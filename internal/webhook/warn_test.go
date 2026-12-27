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
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"

	"github.com/go-logr/logr"
	admissionv1 "k8s.io/api/admission/v1"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/match"
	"github.com/vfarcic/dot-policy/internal/metrics"
)

// auditing is a rule that only warns, although it says Block.
func auditing(name string) *policyv1alpha1.Rule {
	return rule(name, func(s *policyv1alpha1.RuleSpec) {
		s.Mode, s.OnJudgeFailure = policyv1alpha1.AuditMode, policyv1alpha1.BlockOnJudgeFailure
	}, "")
}

func rejectAll(context.Context, judge.ScoreRequest) (float64, error) { return 0, nil }

func expectSilence(t *testing.T, what string, r *admissionv1.AdmissionResponse) {
	t.Helper()
	if !r.Allowed || len(r.Warnings) > 0 {
		t.Errorf("%s: %+v", what, r)
	}
}

func expectWarning(t *testing.T, what string, r *admissionv1.AdmissionResponse, texts ...string) {
	t.Helper()
	all := strings.Join(r.Warnings, "\n")
	if !r.Allowed || slices.ContainsFunc(append(texts, "(not enforced)"), func(text string) bool { return !strings.Contains(all, text) }) {
		t.Errorf("%s: %+v", what, r)
	}
}

// TestOutcomesOfWarnings: a rule in Audit mode never rejects, whatever goes wrong and whatever
// its onJudgeFailure says. Only a violation that the judges found causes a warning.
func TestOutcomesOfWarnings(t *testing.T) {
	h := newHandler(Limits{1, 1, 1}, Limits{1, 1, 1}, logr.Discard())
	h.unjudged = func([]*policyv1alpha1.Rule) { t.Error("audit is told about it") }
	s := &submission{admissionHandler: h, request: &incoming{}, warns: true, rules: []*policyv1alpha1.Rule{auditing("r")},
		resource: match.Resource{Resource: podResource, Namespaced: true, Namespace: "a"}}
	check := func(what string, d decision, violated bool) {
		t.Helper()
		if !d.allowed || d.unjudged || (len(d.warnings) > 0) != violated {
			t.Errorf("%s: %+v", what, d)
		}
	}
	outcomes, failures := outcomesAndFailures(t)
	for outcome, reason := range outcomes {
		check(string(outcome), s.decide(judge.Result{Verdicts: []judge.Verdict{{Outcome: outcome, Explanation: "x"}}}), reason == metrics.AdmissionViolated)
	}
	for f := range failures {
		v := judge.Verdict{Outcome: judge.CouldNotJudge, Scored: true, Threshold: 0.5,
			Failure: judge.Failure{Component: f.component, Reason: f.reason, Message: "m"}}
		check(string(f.component)+" "+string(f.reason), s.decide(judge.Result{Verdicts: []judge.Verdict{v}}), false)
	}
	for _, c := range []cause{tooMany, tooShort, canceled, tooDeep, tooBig("m"), noJudges, mistake, malformed} {
		check(c.text, s.without(c), false)
		check(c.text+", without rules", withoutRules(warningPath, c), false)
	}
	check("no verdict", s.decide(judge.Result{}), false)
}

// TestWarnings: rules in Audit mode are judged for warnings alone, and in requests of their
// own.
func TestWarnings(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	judges := scorer(func(_ context.Context, r judge.ScoreRequest) (float64, error) {
		mu.Lock()
		defer mu.Unlock()
		texts := make([]string, len(r.Rules))
		for i, rule := range r.Rules {
			texts[i] = rule.Text
		}
		asked = append(asked, strings.Join(texts, " "))
		return 0, nil
	})
	expectAsked := func(what string, want ...string) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if !slices.Equal(asked, want) {
			t.Errorf("%s: the judges were asked about %q, want %q", what, asked, want)
		}
		asked = nil
	}
	h := handlerWith(t, judges, Limits{4, 10, 100}, auditing("a"), auditing("b"), rule("enforced", blocking(), ""))
	h.unjudged = func([]*policyv1alpha1.Rule) { t.Error("something counts as admitted without being judged") }

	expectWarning(t, "a violation", send(t, h, call{path: warningPath}.request()), `violates rule "a"`, `violates rule "b"`, "A model explains: It does.")
	expectAsked("for warnings", "Text of a. Text of b.")
	for _, path := range []string{rulesPath, blockingPath} {
		r := send(t, h, call{path: path}.request())
		if expectDenial(t, path, r, http.StatusForbidden, `Rule "enforced"`); strings.Contains(r.Result.Message, `"a"`) || len(r.Warnings) > 0 {
			t.Errorf("%s has something about rules in Audit mode: %+v", path, r)
		}
	}
	expectAsked("for enforcement", "Text of enforced.")
	expectWarning(t, "again", send(t, h, call{path: warningPath}.request()), `violates rule "a"`)
	expectAsked("again, from the cache")

	silent := func(what string, c call) {
		t.Helper()
		c.path = warningPath
		expectSilence(t, what, send(t, h, c.request()))
		expectAsked(what)
	}
	silent("written by Kubernetes", call{username: match.APIServer, name: "new"})
	silent("created by a controller", call{username: "system:serviceaccount:kube-system:replicaset-controller", name: "new"})
	silent("unchanged", call{operation: "UPDATE", object: configMapJSON(`"a":"b"`), old: configMapJSON(`"a":"b"`)})
	silent("deleted", call{operation: "DELETE"})
	silent("too big", call{object: configMapJSON(`"a":"` + strings.Repeat("some words ", 20_000) + `"`)})
	silent("unreadable", call{object: `{"kind":1}`})

	h.exemptions.set(&policyv1alpha1.Exemption{Name: "e", Namespace: exemptedNS, Spec: policyv1alpha1.ExemptionSpec{
		Rules: []string{"a"}, Resources: []policyv1alpha1.ExemptedResource{{Resource: configMapResource, Name: "x"}}, Reason: "r",
	}})
	r := send(t, h, call{path: warningPath, object: configMapJSON(`"another":"one"`)}.request())
	if expectWarning(t, "one rule is exempted", r, `violates rule "b"`); strings.Contains(strings.Join(r.Warnings, ""), `rule "a"`) {
		t.Errorf("exempted, but %q", r.Warnings)
	}
	expectAsked("one rule is exempted", "Text of b.")

	h.engine = nil
	silent("without judges", call{})
}

// TestFailingWarnings: mistakes in dot-policy only cost the warning.
func TestFailingWarnings(t *testing.T) {
	for name, judges := range map[string]scorer{
		"a panic":   func(context.Context, judge.ScoreRequest) (float64, error) { panic("hunter2") },
		"an outage": func(context.Context, judge.ScoreRequest) (float64, error) { return 0, errors.New("down") },
	} {
		h := handlerWith(t, judges, Limits{4, 10, 100}, auditing("r"))
		h.unjudged = func([]*policyv1alpha1.Rule) { t.Errorf("%s: audit is told about it", name) }
		expectSilence(t, name, send(t, h, call{path: warningPath}.request()))
		if len(h.warner.slots) != 0 || h.work.used != 0 || h.held.used != 0 {
			t.Errorf("%s: something is still in use", name)
		}
	}
	h := handlerWith(t, rejectAll, Limits{4, 10, 100}, auditing("r"))
	h.exemptions = nil // panics
	expectSilence(t, "a panic in the webhook", send(t, h, call{path: warningPath}.request()))
}

// TestSlowWarnings: an answer isn't delayed for long, and the next try has the warning.
func TestSlowWarnings(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := handlerWith(t, func(ctx context.Context, r judge.ScoreRequest) (float64, error) {
			_, err := complyAfter(10*time.Second)(ctx, r)
			return 0, err
		}, Limits{4, 10, 100}, auditing("r"))
		started := time.Now()
		expectSilence(t, "slow", send(t, h, call{path: warningPath}.request()))
		if took := time.Since(started); took >= warnTimeout || took < 3*time.Second {
			t.Errorf("it took %s", took)
		}
		time.Sleep(10 * time.Second)
		started = time.Now()
		expectWarning(t, "known", send(t, h, call{path: warningPath}.request()), `rule "r"`)
		if took := time.Since(started); took > 0 {
			t.Errorf("a known answer took %s", took)
		}
	})
}

// TestEnforcementComesFirst: warnings take nothing that enforcement would have to wait for.
func TestEnforcementComesFirst(t *testing.T) {
	object := func(i int) string { return configMapJSON(fmt.Sprintf(`"n":"%d"`, i)) }
	t.Run("judges", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			judges := complyAfter(3 * time.Second)
			// The engine has one place, and it isn't for warnings.
			h := handlerFor(t, judge.Config{DecisionModel: judges, LLM: judges, MaxConcurrent: 1}, Limits{1, 10, 100}, auditing("a"), rule("r", nil, ""))
			var wg sync.WaitGroup
			for i := range 20 {
				wg.Go(func() {
					started := time.Now()
					expectSilence(t, "a warning", send(t, h, call{path: warningPath, object: object(i), username: fmt.Sprint("user", i%10)}.request()))
					if time.Since(started) >= warnTimeout {
						t.Error("somebody waited for a warning")
					}
				})
			}
			synctest.Wait()
			if running := len(h.warner.slots); running != warnInAll {
				t.Errorf("%d judgments for warnings", running)
			}
			started := time.Now()
			expectSilence(t, "enforcement", send(t, h, call{object: object(1), username: "user1"}.request()))
			if took := time.Since(started); took != 3*time.Second {
				t.Errorf("enforcement took %s", took)
			}
			wg.Wait()
		})
	})
	t.Run("one user", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := handlerWith(t, complyAfter(3*time.Second), Limits{4, 10, 100}, auditing("a"))
			var wg sync.WaitGroup
			for i := range 10 {
				wg.Go(func() { send(t, h, call{path: warningPath, object: object(i)}.request()) })
			}
			synctest.Wait()
			if running := len(h.warner.slots); running != warnPerShare {
				t.Errorf("one user has %d judgments for warnings", running)
			}
			wg.Wait()
		})
	})
	t.Run("share", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := handlerWith(t, rejectAll, Limits{4, 0.0001, 10}, auditing("a"), rule("r", nil, ""))
			warned := 0
			for i := range 10 {
				warned += len(send(t, h, call{path: warningPath, object: object(i)}.request()).Warnings)
			}
			if warned != 5 {
				t.Errorf("%d warnings, want half of the burst", warned)
			}
			for i := range 5 {
				expectDenial(t, "what is left", send(t, h, call{object: object(i)}.request()), http.StatusForbidden, "violates")
			}
			expectUnjudged(t, "nothing is left", send(t, h, call{object: object(5)}.request()), "in time")
		})
	})
	t.Run("rate limit", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			limited := true
			h := handlerWith(t, func(context.Context, judge.ScoreRequest) (float64, error) {
				if limited {
					return 0, &judge.Error{Reason: judge.ReasonRateLimited, Message: "HTTP status 429"}
				}
				return 0, nil
			}, Limits{4, 10, 100}, auditing("a"), rule("r", nil, ""))
			expectUnjudged(t, "enforcement", send(t, h, call{}.request()), "rate limit")
			limited = false
			expectSilence(t, "right after a rate limit", send(t, h, call{path: warningPath}.request()))
			expectDenial(t, "enforcement goes on", send(t, h, call{}.request()), http.StatusForbidden, "violates")
			time.Sleep(warnPause)
			expectWarning(t, "later", send(t, h, call{path: warningPath}.request()))
		})
	})
	t.Run("memory", func(t *testing.T) {
		p := newPool(100, 50)
		if p.try(51) != nil {
			t.Error("warnings can have more than half")
		}
		first := p.try(40)
		if first == nil || p.try(11) != nil {
			t.Error("warnings have less or more than half together")
		}
		if release := p.acquire(t.Context(), "joe", 50); release == nil {
			t.Error("nothing is left for enforcement")
		} else if first(); p.try(1) != nil {
			t.Error("half isn't left for enforcement")
		} else {
			release()
		}
		if first(); p.used != 0 || len(p.byUser) != 0 {
			t.Errorf("%d is in use", p.used)
		}
	})
}

// TestLengthOfWarnings: the API server cuts what is longer than 256 characters, and drops
// what comes after 4,096. The warnings of a request can come from both kinds of rules.
func TestLengthOfWarnings(t *testing.T) {
	const cutAfter, dropAfter = 256, 4096
	explanation := strings.TrimSpace(strings.Repeat("because of Größe ", 100))
	findings := make([]finding, 30)
	for i := range findings {
		findings[i] = finding{rule: auditing(fmt.Sprintf("%d%s", i, strings.Repeat("a", 251))), cause: tooMany,
			verdict: judge.Verdict{Outcome: judge.Violated, Explanation: explanation}}
	}
	all := append(violationWarnings(findings), unjudgedWarnings(findings)...)
	total := 0
	for i, warning := range all {
		length := utf8.RuneCountInString(warning)
		if total += length; length > cutAfter || slices.Contains(all[:i], warning) {
			t.Errorf("%d characters, or twice: %s", length, warning)
		}
	}
	if total > dropAfter {
		t.Errorf("%d characters together", total)
	}

	// The longest one that a judge has given in the evaluation fits.
	text := strings.TrimSpace(strings.Repeat("0123456 ", 40))
	short := violationWarnings([]finding{{rule: auditing("databases-stay-internal"), verdict: judge.Verdict{Explanation: text}}})
	if len(short) != 2 || strings.Count(strings.Join(short, " "), "0123456") != 40 {
		t.Errorf("%q", short)
	}
	if got := split(strings.Repeat("x", 1000), "a: ", "b: "); len(got) != 2 || !strings.HasPrefix(got[1], "b: x") || !strings.HasSuffix(got[1], "…") {
		t.Errorf("without spaces: %q", got)
	}
}

func TestWithoutLLM(t *testing.T) {
	judges := scorer(rejectAll)
	h := handlerFor(t, judge.Config{DecisionModel: judges, WithoutLLM: true}, Limits{4, 10, 100},
		auditing("a"), rule("enforced", nil, ""))
	r := send(t, h, call{path: warningPath}.request())
	expectWarning(t, "a violation", r, `violates rule "a"`, judge.DecidedAlone, "The rule: Text of a.")
	d := send(t, h, call{path: rulesPath}.request())
	expectDenial(t, "a violation", d, http.StatusForbidden, `Rule "enforced": Text of enforced.`+"\n"+judge.DecidedAlone+"\n")
	if all := strings.Join(r.Warnings, "") + d.Result.Message; strings.Contains(strings.ToLower(all), "a model") {
		t.Errorf("a model is said to have written it: %s", all)
	}
	if strings.Count(d.Result.Message, "Text of enforced.") != 1 {
		t.Errorf("the rule is shown twice: %s", d.Result.Message)
	}
}
