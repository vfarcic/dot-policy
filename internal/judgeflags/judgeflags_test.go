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

package judgeflags

import (
	"errors"
	"flag"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/judge/jev"
	"github.com/vfarcic/dot-policy/internal/judge/openai"
)

func parse(t *testing.T, args ...string) Config {
	t.Helper()
	var c Config
	flags := flag.NewFlagSet("", flag.ContinueOnError)
	c.Register(flags, 7)
	if err := flags.Parse(args); err != nil {
		t.Fatal(err)
	}
	return c
}

// TestCallLimit checks that the retry after a 503 counts, and that nothing is sent
// once the limit is reached.
func TestCallLimit(t *testing.T) {
	var received atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		received.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	t.Setenv(jev.KeyEnv, "k")
	t.Setenv(openai.KeyEnv, "k")

	for limit, want := range map[string]int64{"1": 1, "2": 2, "3": 2} {
		received.Store(0)
		judges, err := parse(t, "-max-calls="+limit, "-allow-http", "-jev-url="+server.URL, "-llm-url="+server.URL).Judges()
		if err != nil {
			t.Fatal(err)
		}
		engine, err := judge.New(judges.Config())
		if err != nil {
			t.Fatal(err)
		}
		result, err := engine.Judge(t.Context(), judge.Input{
			Object: map[string]any{"apiVersion": "v1", "kind": "ConfigMap"},
			Rules:  []judge.Rule{{Name: "a", Text: "A."}},
		})
		if err != nil || len(result.Verdicts) != 1 || result.Verdicts[0].Outcome != judge.CouldNotJudge {
			t.Errorf("-max-calls=%s: %+v, %v", limit, result, err)
		}
		if received.Load() != want || judges.Requests() != want {
			t.Errorf("-max-calls=%s: %d requests, reported %d, want %d", limit, received.Load(), judges.Requests(), want)
		}
	}
}

func TestJudgesRejects(t *testing.T) {
	t.Setenv(jev.KeyEnv, "k")
	t.Setenv(openai.KeyEnv, "k")
	for _, arg := range []string{"-max-calls=0", "-threshold=0", "-threshold=1.1", "-threshold=NaN"} {
		name, _, _ := strings.Cut(arg, "=")
		if _, err := parse(t, arg).Judges(); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: err = %v", arg, err)
		}
	}
	if _, err := parse(t).Judges(); err != nil {
		t.Errorf("the defaults: %v", err)
	}
}

// TestWithoutLLM: only the option turns the LLM off. A missing key doesn't.
func TestWithoutLLM(t *testing.T) {
	t.Setenv(jev.KeyEnv, "k")
	t.Setenv(openai.KeyEnv, "")
	if _, err := parse(t).Judges(); !errors.Is(err, judge.ErrNoKey) {
		t.Errorf("without a key: %v", err)
	}
	t.Setenv(jev.KeyEnv, "")
	if _, err := parse(t, "-without-llm").Judges(); !errors.Is(err, judge.ErrNoKey) || !strings.Contains(err.Error(), jev.KeyEnv) {
		t.Errorf("without the classifier's key: %v", err)
	}
	t.Setenv(jev.KeyEnv, "k")
	for arg, want := range map[string]float64{
		"-llm-timeout=60s": judge.DefaultThresholdWithoutLLM, "-threshold=0.7": 0.7, "-threshold=0.3": 0.3,
	} {
		c := parse(t, "-without-llm", arg)
		judges, err := c.Judges()
		if err != nil {
			t.Fatal(err)
		}
		engine, err := judge.New(judges.Config())
		if err != nil {
			t.Fatal(err)
		}
		if engine.Threshold() != want || judges.Config().LLM != nil || c.Timeout() != judge.DefaultTimeout {
			t.Errorf("%s: threshold %v, LLM %v, timeout %s", arg, engine.Threshold(), judges.Config().LLM, c.Timeout())
		}
	}
}

// TestTimeout checks that a longer limit for a request isn't cut off by the
// engine's limit for the judgment.
func TestTimeout(t *testing.T) {
	if got := parse(t).Timeout(); got != judge.DefaultTimeout {
		t.Errorf("default = %s", got)
	}
	if got := parse(t, "-llm-timeout=60s").Timeout(); got != 60*time.Second+jev.DefaultTimeout {
		t.Errorf("with -llm-timeout=60s = %s", got)
	}
}

func TestFromEnvironment(t *testing.T) {
	t.Setenv("DOT_POLICY_LLM_MODEL", "from-env")
	t.Setenv("DOT_POLICY_JEV_MODEL", "")
	var c Config
	flags := flag.NewFlagSet("", flag.ContinueOnError)
	c.RegisterJudges(flags)
	if flags.Lookup("max-calls") != nil {
		t.Error("RegisterJudges adds -max-calls")
	}
	if err := FromEnvironment(flags); err != nil {
		t.Fatal(err)
	}
	if c.LLM.Model != "from-env" || c.Jev.Model != jev.DefaultModel {
		t.Errorf("models = %q, %q", c.LLM.Model, c.Jev.Model)
	}
	t.Setenv("DOT_POLICY_THRESHOLD", "high")
	if err := FromEnvironment(flags); err == nil || !strings.Contains(err.Error(), "DOT_POLICY_THRESHOLD") {
		t.Errorf("err = %v", err)
	}
}

// TestServiceLinks has a flag whose variable Kubernetes also sets for a Service.
func TestServiceLinks(t *testing.T) {
	flags := flag.NewFlagSet("", flag.ContinueOnError)
	port := flags.Int("webhook-port", 9443, "")
	const name = "DOT_POLICY_WEBHOOK_PORT"
	for _, value := range []string{
		"tcp://10.96.0.7:443", "udp://10.96.0.7:443", "sctp://10.96.0.7:443", "tcp://[fd00::7]:443",
	} {
		t.Setenv(name, value)
		if err := FromEnvironment(flags); err != nil || *port != 9443 {
			t.Errorf("%s: port = %d, err = %v", value, *port, err)
		}
	}
	t.Setenv(name, "9444")
	if err := FromEnvironment(flags); err != nil || *port != 9444 {
		t.Errorf("port = %d, err = %v", *port, err)
	}
	for _, value := range []string{
		"https", "tcp://", "tcp://9444", "tcp://10.96.0.7", "tcp://10.96.0.7:", "tcp://:443", "tcp://10.96.0.7:x",
		"tcp://10.96.0.7:443/x", "tcp://10.96.0.7:443 9444", "x tcp://10.96.0.7:443", "http://10.96.0.7:443",
		"10.96.0.7:443", "tcp://fd00::7:443",
	} {
		t.Setenv(name, value)
		if err := FromEnvironment(flags); err == nil {
			t.Errorf("%q is ignored", value)
		}
	}
}

func TestMissingKey(t *testing.T) {
	t.Setenv(jev.KeyEnv, "")
	t.Setenv(openai.KeyEnv, "k")
	if _, err := parse(t).Judges(); !errors.Is(err, judge.ErrNoKey) || !strings.Contains(err.Error(), jev.KeyEnv) {
		t.Errorf("err = %v", err)
	}
}
