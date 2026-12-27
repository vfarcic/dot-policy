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

// Command evaluate judges the research manifests with real judges and compares the
// verdicts with their labels. It makes paid calls, so nothing else runs it: see
// README.md.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/vfarcic/dot-policy/internal/crd"
	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/judge/jev"
	"github.com/vfarcic/dot-policy/internal/judge/openai"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "evaluate:", err)
		os.Exit(1)
	}
}

type options struct {
	data, out, only           string
	limit, repeats, workers   int
	maxCalls                  int64
	threshold                 float64
	jev                       jev.Config
	llm                       openai.Config
	priceJev, priceIn, priceO float64
}

func parse(args []string) (options, error) {
	var o options
	flags := flag.NewFlagSet("evaluate", flag.ContinueOnError)
	flags.StringVar(&o.data, "data", "research/2026-12-admission",
		"directory with rules.json, labels.json, manifests and crds")
	flags.StringVar(&o.out, "out", "", "directory for verdicts.jsonl and summary.json; nothing is written if empty")
	flags.StringVar(&o.only, "only", "", "comma-separated manifest IDs; all of them if empty")
	flags.IntVar(&o.limit, "limit", 0, "judge only the first manifests; 0 means all")
	flags.IntVar(&o.repeats, "repeats", 1, "how often to judge every manifest, without a cache in between")
	flags.IntVar(&o.workers, "concurrency", 4, "manifests judged at the same time")
	flags.Int64Var(&o.maxCalls, "max-calls", 20, "hard limit on HTTP requests to both judges together")
	flags.Float64Var(&o.threshold, "threshold", judge.DefaultThreshold, "scores from here on are admitted without the LLM")
	flags.StringVar(&o.jev.URL, "jev-url", jev.DefaultURL, "")
	flags.StringVar(&o.jev.Model, "jev-model", jev.DefaultModel, "")
	flags.DurationVar(&o.jev.Timeout, "jev-timeout", jev.DefaultTimeout, "")
	flags.StringVar(&o.llm.URL, "llm-url", openai.DefaultURL, "")
	flags.BoolVar(&o.jev.AllowHTTP, "allow-http", false,
		"accept http URLs although API keys are set, which are then sent unencrypted")
	flags.StringVar(&o.llm.Model, "llm-model", openai.DefaultModel, "")
	flags.DurationVar(&o.llm.Timeout, "llm-timeout", openai.DefaultTimeout, "")
	flags.StringVar(&o.llm.ReasoningEffort, "llm-effort", "", "reasoning effort; the model's default if empty")
	flags.Float64Var(&o.priceJev, "jev-price", 0.042, "USD per million input tokens")
	flags.Float64Var(&o.priceIn, "llm-price-in", 0.10, "USD per million input tokens")
	flags.Float64Var(&o.priceO, "llm-price-out", 0.50, "USD per million output tokens")
	if err := flags.Parse(args); err != nil {
		return o, err
	}
	if flags.NArg() > 0 || o.repeats < 1 || o.workers < 1 || o.maxCalls < 1 || o.limit < 0 {
		return o, errors.New("unexpected argument, or a number that is too low")
	}
	o.llm.AllowHTTP = o.jev.AllowHTTP
	return o, nil
}

// limitedTransport makes the call limit hold whatever the engine does.
type limitedTransport struct {
	used, limit atomic.Int64
	next        http.RoundTripper
}

var errLimit = errors.New("the call limit (-max-calls) is reached")

func (t *limitedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if t.used.Add(1) > t.limit.Load() {
		t.used.Add(-1)
		return nil, errLimit
	}
	return t.next.RoundTrip(r)
}

type testCase struct {
	ID     string            `json:"id"`
	Group  string            `json:"group"`
	Labels map[string]string `json:"labels"`

	object map[string]any
}

func readJSON(path string, into any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, into); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func load(o options) (cases []testCase, rules []judge.Rule, err error) {
	if err := readJSON(filepath.Join(o.data, "labels.json"), &cases); err != nil {
		return nil, nil, err
	}
	texts := map[string]string{}
	if err := readJSON(filepath.Join(o.data, "rules.json"), &texts); err != nil {
		return nil, nil, err
	}
	for _, name := range slices.Sorted(maps.Keys(texts)) {
		rules = append(rules, judge.Rule{Name: name, Text: texts[name]})
	}
	if o.only != "" {
		wanted := strings.Split(o.only, ",")
		cases = slices.DeleteFunc(cases, func(c testCase) bool { return !slices.Contains(wanted, c.ID) })
		if len(cases) != len(wanted) {
			return nil, nil, errors.New("-only names a manifest that doesn't exist")
		}
	}
	if o.limit > 0 && o.limit < len(cases) {
		cases = cases[:o.limit]
	}
	for i := range cases {
		path := filepath.Join(o.data, "manifests", cases[i].ID+".yaml")
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, nil, err
		}
		if err := yaml.Unmarshal(data, &cases[i].object); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	return cases, rules, nil
}

// record is a line of verdicts.jsonl.
type record struct {
	ID          string        `json:"id"`
	Rule        string        `json:"rule"`
	Repeat      int           `json:"repeat"`
	Expected    string        `json:"expected"`
	Outcome     judge.Outcome `json:"outcome"`
	Score       *float64      `json:"score,omitempty"`
	Explanation string        `json:"explanation,omitempty"`
}

func run(ctx context.Context, args []string, out io.Writer) error {
	o, err := parse(args)
	if err != nil {
		return err
	}
	cases, rules, err := load(o)
	if err != nil {
		return err
	}
	schemas, err := crd.ReadFiles(filepath.Join(o.data, "crds"))
	if err != nil {
		return err
	}
	transport := &limitedTransport{next: http.DefaultTransport}
	transport.limit.Store(o.maxCalls)
	o.jev.Transport, o.llm.Transport = transport, transport
	decisionModel, err := jev.New(o.jev)
	if err != nil {
		return err
	}
	llm, err := openai.New(o.llm)
	if err != nil {
		return err
	}
	var mu sync.Mutex
	calls := map[judge.Component][]judge.Call{}
	engine, err := judge.New(judge.Config{
		DecisionModel: decisionModel, LLM: llm, Schemas: schemas, Threshold: o.threshold,
		CacheSize:     -1, // every repeat has to be judged
		MaxConcurrent: o.workers,
		Hooks: judge.Hooks{Called: func(c judge.Call) {
			mu.Lock()
			defer mu.Unlock()
			calls[c.Component] = append(calls[c.Component], c)
		}},
	})
	if err != nil {
		return err
	}

	summary := Summary{
		Date: time.Now().UTC().Format(time.DateOnly), DecisionModel: decisionModel.ID(), LLM: llm.ID(),
		Threshold: o.threshold, Manifests: len(cases),
	}
	var records []record
	var latencies []time.Duration
	for repeat := range o.repeats {
		batch, times, err := judgeAll(ctx, engine, cases, rules, repeat, o.workers)
		if err != nil {
			return err
		}
		records, latencies = append(records, batch...), append(latencies, times...)
		summary.Runs = append(summary.Runs, scoreRun(cases, batch, o.threshold))
	}
	summary.Latency = percentiles(latencies)
	summary.Calls = map[judge.Component]CallSummary{
		judge.ComponentDecisionModel: summarizeCalls(calls[judge.ComponentDecisionModel], o.priceJev, 0),
		judge.ComponentLLM:           summarizeCalls(calls[judge.ComponentLLM], o.priceIn, o.priceO),
	}
	summary.HTTPRequests = transport.used.Load()

	encoded, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(out, string(encoded)); err != nil {
		return err
	}
	if o.out == "" {
		return nil
	}
	return write(o.out, encoded, records)
}

func judgeAll(ctx context.Context, engine *judge.Engine, cases []testCase, rules []judge.Rule, repeat, workers int) (
	[]record, []time.Duration, error) {
	records := make([][]record, len(cases))
	latencies := make([]time.Duration, len(cases))
	errs := make([]error, len(cases))
	slots := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i, c := range cases {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			if errs[i] = ctx.Err(); errs[i] != nil {
				return
			}
			started := time.Now()
			result, err := engine.Judge(ctx, judge.Input{Object: c.object, HasStatusSubresource: true, Rules: rules})
			latencies[i], errs[i] = time.Since(started), err
			for _, v := range result.Verdicts {
				r := record{
					ID: c.ID, Rule: v.Rule, Repeat: repeat, Expected: c.expected(v.Rule),
					Outcome: v.Outcome, Explanation: v.Explanation,
				}
				if v.Scored {
					r.Score = &v.Score
				}
				records[i] = append(records[i], r)
			}
		})
	}
	wg.Wait()
	return slices.Concat(records...), latencies, errors.Join(errs...)
}

func write(dir string, summary []byte, records []record) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	var lines strings.Builder
	for _, r := range records {
		line, err := json.Marshal(r)
		if err != nil {
			return err
		}
		lines.Write(line)
		lines.WriteByte('\n')
	}
	return errors.Join(
		os.WriteFile(filepath.Join(dir, "verdicts.jsonl"), []byte(lines.String()), 0o644),
		os.WriteFile(filepath.Join(dir, "summary.json"), append(summary, '\n'), 0o644))
}
