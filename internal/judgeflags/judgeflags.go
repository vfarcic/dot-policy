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

// Package judgeflags configures the judges of the manager and the command-line tools.
// They share the names of the flags. The tools also have a limit on paid requests.
package judgeflags

import (
	"errors"
	"flag"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/judge/jev"
	"github.com/vfarcic/dot-policy/internal/judge/openai"
)

// Config is what the flags set.
type Config struct {
	Jev        jev.Config
	LLM        openai.Config
	WithoutLLM bool
	AllowHTTP  bool
	// Threshold is nil if it isn't set: the default depends on WithoutLLM.
	Threshold *float64
	MaxCalls  int64
}

// EnvPrefix starts the environment variables that set flags.
const EnvPrefix = "DOT_POLICY_"

// FromEnvironment sets the flags that have a variable, such as DOT_POLICY_LLM_URL
// for -llm-url. Empty ones don't count: that is what CI systems pass for settings
// that don't exist. Neither do those that Kubernetes sets for a Service. Call it before
// parsing the arguments, so that those win.
func FromEnvironment(flags *flag.FlagSet) error {
	var errs []error
	flags.VisitAll(func(f *flag.Flag) {
		name := EnvPrefix + strings.ToUpper(strings.ReplaceAll(f.Name, "-", "_"))
		if value := os.Getenv(name); value != "" && !isServiceLink(name, value) {
			if err := flags.Set(f.Name, value); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", name, err))
			}
		}
	})
	return errors.Join(errs...)
}

// isServiceLink reports whether Kubernetes set the variable. It tells containers about the
// Services in their namespace, so with the Service dot-policy-webhook they have
// DOT_POLICY_WEBHOOK_PORT=tcp://10.0.0.1:443. No flag may end in the other names it uses,
// such as -service-port or -service-host: their values look like what users write.
//
// The whole value has to be a protocol, an IP address and a port. Anything else is a
// mistake of the user, who should hear about it.
func isServiceLink(name, value string) bool {
	protocol, address, _ := strings.Cut(value, "://")
	if !strings.HasSuffix(name, "_PORT") || !slices.Contains([]string{"tcp", "udp", "sctp"}, protocol) {
		return false
	}
	_, err := netip.ParseAddrPort(address)
	return err == nil
}

// Register adds the flags of a tool that runs once. maxCalls is the default limit on
// requests.
func (c *Config) Register(flags *flag.FlagSet, maxCalls int64) {
	c.RegisterJudges(flags)
	flags.Int64Var(&c.MaxCalls, "max-calls", maxCalls, "hard limit on HTTP requests to both judges together")
}

// RegisterJudges adds the flags without -max-calls, for a program that keeps running
// and limits its judgments itself.
func (c *Config) RegisterJudges(flags *flag.FlagSet) {
	c.MaxCalls = math.MaxInt64
	flags.Func("threshold", fmt.Sprintf("score above 0 and up to 1 from which a manifest passes without asking the LLM "+
		"(default %v, or %v with -without-llm)", judge.DefaultThreshold, judge.DefaultThresholdWithoutLLM), func(value string) error {
		threshold, err := strconv.ParseFloat(value, 64)
		if err != nil {
			return errors.New("not a number")
		}
		c.Threshold = &threshold
		return nil
	})
	flags.BoolVar(&c.WithoutLLM, "without-llm", false,
		"never ask an LLM: every score below the threshold is a violation, without an explanation; needs no OPENAI_API_KEY")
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
	if c.WithoutLLM {
		return max(judge.DefaultTimeout, c.Jev.Timeout)
	}
	return max(judge.DefaultTimeout, c.Jev.Timeout+c.LLM.Timeout)
}

// Judges are configured judges that share the limit on requests.
type Judges struct {
	config    judge.Config
	transport *limitedTransport
}

// Config returns the settings of an engine that come from the flags.
func (j *Judges) Config() judge.Config { return j.config }

// Judges returns the judges. API keys come from the environment.
func (c Config) Judges() (*Judges, error) {
	if c.MaxCalls < 1 {
		return nil, errors.New("-max-calls must be at least 1")
	}
	config := judge.Config{WithoutLLM: c.WithoutLLM, Timeout: c.Timeout()}
	if c.Threshold != nil {
		if !(*c.Threshold > 0 && *c.Threshold <= 1) { // also true for NaN
			return nil, errors.New("-threshold must be above 0 and at most 1")
		}
		config.Threshold = *c.Threshold
	}
	transport := &limitedTransport{limit: c.MaxCalls, next: http.DefaultTransport}
	c.Jev.Transport, c.LLM.Transport = transport, transport
	c.Jev.AllowHTTP, c.LLM.AllowHTTP = c.AllowHTTP, c.AllowHTTP
	decisionModel, err := jev.New(c.Jev)
	if err != nil {
		return nil, err
	}
	config.DecisionModel = decisionModel
	if !c.WithoutLLM {
		llm, err := openai.New(c.LLM)
		if err != nil {
			return nil, err
		}
		config.LLM = llm
	}
	return &Judges{config, transport}, nil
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
