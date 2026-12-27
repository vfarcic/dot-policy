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

// Package judgeflags configures the judges of command-line tools. The tools share
// the names of the flags, and a limit on the paid requests.
package judgeflags

import (
	"errors"
	"flag"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/judge/jev"
	"github.com/vfarcic/dot-policy/internal/judge/openai"
)

// Config is what the flags set.
type Config struct {
	Jev       jev.Config
	LLM       openai.Config
	AllowHTTP bool
	Threshold float64
	MaxCalls  int64
}

// Register adds the flags. maxCalls is the default limit on requests.
func (c *Config) Register(flags *flag.FlagSet, maxCalls int64) {
	flags.Int64Var(&c.MaxCalls, "max-calls", maxCalls, "hard limit on HTTP requests to both judges together")
	flags.Float64Var(&c.Threshold, "threshold", judge.DefaultThreshold,
		"score above 0 and up to 1 from which a manifest passes without asking the LLM")
	flags.StringVar(&c.Jev.URL, "jev-url", jev.DefaultURL, "URL of the decision model, without /systemone")
	flags.StringVar(&c.Jev.Model, "jev-model", jev.DefaultModel, "decision model")
	flags.DurationVar(&c.Jev.Timeout, "jev-timeout", jev.DefaultTimeout, "limit for a request to the decision model")
	flags.StringVar(&c.LLM.URL, "llm-url", openai.DefaultURL, "URL of the LLM, without /chat/completions")
	flags.StringVar(&c.LLM.Model, "llm-model", openai.DefaultModel, "LLM")
	flags.DurationVar(&c.LLM.Timeout, "llm-timeout", openai.DefaultTimeout, "limit for a request to the LLM")
	flags.StringVar(&c.LLM.ReasoningEffort, "llm-effort", "", "reasoning effort of the LLM; the model's default if empty")
	flags.BoolVar(&c.AllowHTTP, "allow-http", false,
		"accept http URLs although API keys are set, which are then sent unencrypted")
}

// Timeout limits a judgment as a whole. The engine's default would cut off requests
// that the flags give more time.
func (c Config) Timeout() time.Duration {
	return max(judge.DefaultTimeout, c.Jev.Timeout+c.LLM.Timeout)
}

// Judges are configured judges that share the limit on requests.
type Judges struct {
	DecisionModel *jev.Model
	LLM           *openai.Model
	transport     *limitedTransport
}

// Judges returns the judges. API keys come from the environment.
func (c Config) Judges() (*Judges, error) {
	if c.MaxCalls < 1 {
		return nil, errors.New("-max-calls must be at least 1")
	}
	if !(c.Threshold > 0 && c.Threshold <= 1) { // also true for NaN
		return nil, errors.New("-threshold must be above 0 and at most 1")
	}
	transport := &limitedTransport{limit: c.MaxCalls, next: http.DefaultTransport}
	c.Jev.Transport, c.LLM.Transport = transport, transport
	c.Jev.AllowHTTP, c.LLM.AllowHTTP = c.AllowHTTP, c.AllowHTTP
	decisionModel, err := jev.New(c.Jev)
	if err != nil {
		return nil, err
	}
	llm, err := openai.New(c.LLM)
	if err != nil {
		return nil, err
	}
	return &Judges{decisionModel, llm, transport}, nil
}

// Requests returns how many requests were sent.
func (j *Judges) Requests() int64 { return j.transport.used.Load() }

// limitedTransport makes the call limit hold whatever the engine does.
type limitedTransport struct {
	used  atomic.Int64
	limit int64
	next  http.RoundTripper
}

var errLimit = errors.New("the call limit (-max-calls) is reached")

func (t *limitedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if t.used.Add(1) > t.limit {
		t.used.Add(-1)
		return nil, errLimit
	}
	return t.next.RoundTrip(r)
}
