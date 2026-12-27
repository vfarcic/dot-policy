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

// Command rule-test judges example manifests with the rules in files and compares
// the verdicts with the answers the examples should get. It needs no cluster, but
// it makes paid calls to the judges. See "Testing rules" in README.md.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/vfarcic/dot-policy/internal/crd"
	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/judgeflags"
)

// Exit codes. A run that is both failed and incomplete is incomplete.
const (
	exitPassed     = 0
	exitFailed     = 1 // an example got the wrong answer, always or sometimes
	exitIncomplete = 2 // wrong usage, or an example that couldn't be judged
)

const (
	envPrefix = "DOT_POLICY_"

	outputText = "text"
	outputJSON = "json"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

type options struct {
	rules          []string
	examples, crds string
	output         string
	repeats        int
	concurrency    int
	failOnWarnings bool
	judges         judgeflags.Config
}

func parse(args []string, stderr io.Writer) (options, error) {
	var o options
	flags := flag.NewFlagSet("rule-test", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&o.examples, "examples", "", "folder with the subfolders admit and reject (required)")
	flags.StringVar(&o.crds, "crds", "", "folder with the CustomResourceDefinitions of the examples' kinds")
	flags.StringVar(&o.output, "output", outputText, "text or json")
	flags.IntVar(&o.repeats, "repeats", 1, "how often to judge every example, to find answers that vary")
	flags.IntVar(&o.concurrency, "concurrency", 4, "examples judged at the same time")
	flags.BoolVar(&o.failOnWarnings, "fail-on-warnings", false,
		"treat warnings, such as a rule without an example in reject, like mistakes in files")
	o.judges.Register(flags, 100)

	err := fromEnvironment(flags)
	if err == nil {
		err = flags.Parse(args)
	}
	o.rules = flags.Args()
	switch {
	case errors.Is(err, flag.ErrHelp):
		_, _ = fmt.Fprintf(stderr, "Usage: rule-test -examples DIR [flags] RULE_FILE...\n\n"+
			"Every flag can also be set with an environment variable, such as %sLLM_URL for -llm-url.\n"+
			"API keys come only from TYPESAFE_API_KEY and OPENAI_API_KEY.\n\n", envPrefix)
		flags.SetOutput(stderr)
		flags.PrintDefaults()
	case err != nil:
	case len(o.rules) == 0:
		err = errors.New("no rule file is given")
	case slices.ContainsFunc(o.rules, func(rule string) bool { return strings.HasPrefix(rule, "-") }):
		err = errors.New("flags have to come before the rule files")
	case o.examples == "":
		err = errors.New("-examples is required")
	case o.output != outputText && o.output != outputJSON:
		err = errors.New("-output must be text or json")
	case o.repeats < 1 || o.concurrency < 1:
		err = errors.New("-repeats and -concurrency must be at least 1")
	}
	return o, err
}

// fromEnvironment sets the flags that have a variable. Empty ones don't count: that
// is what CI systems pass for settings that don't exist.
func fromEnvironment(flags *flag.FlagSet) error {
	var errs []error
	flags.VisitAll(func(f *flag.Flag) {
		name := envPrefix + strings.ToUpper(strings.ReplaceAll(f.Name, "-", "_"))
		if value := os.Getenv(name); value != "" {
			if err := flags.Set(f.Name, value); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", name, err))
			}
		}
	})
	return errors.Join(errs...)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	o, err := parse(args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return exitPassed
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "rule-test: %s\nRun rule-test -help for the flags.\n", printable(oneLine(err.Error())))
		return exitIncomplete
	}
	r := test(ctx, o)
	r.summarize()
	if err := r.write(stdout, o.output); err != nil {
		_, _ = fmt.Fprintln(stderr, "rule-test:", err)
		return exitIncomplete
	}
	switch r.Result {
	case resultPassed:
		return exitPassed
	case resultFailed:
		return exitFailed
	}
	return exitIncomplete
}

// test judges nothing unless every rule and example can be used, so that mistakes
// in files cost nothing.
func test(ctx context.Context, o options) *report {
	r := &report{}
	rules := loadRules(ctx, o.rules, r)
	var definitions *crd.Files
	if o.crds != "" {
		var err error
		if definitions, err = crd.ReadFiles(o.crds); err != nil {
			r.problem("", 0, "-crds: "+err.Error())
		} else {
			for _, ignored := range definitions.Ignored {
				r.warnFile(ignored,
					"it is ignored: CRDs are read only from .yaml, .yml and .json files directly in the -crds folder")
			}
		}
	}
	if len(r.Problems) > 0 {
		return r
	}
	l := loader{options: o, rules: rules, crds: definitions, report: r}
	examples := l.load()
	if o.failOnWarnings {
		r.Problems, r.Warnings = append(r.Problems, r.Warnings...), nil
	}
	if len(r.Problems) > 0 {
		return r
	}
	if needed := int64(len(examples)) * int64(o.repeats); needed > o.judges.MaxCalls {
		r.problem("", 0, fmt.Sprintf("judging needs at least %d requests, which is more than -max-calls allows (%d)",
			needed, o.judges.MaxCalls))
		return r
	}
	judges, err := o.judges.Judges()
	if err != nil {
		r.problem("", 0, err.Error())
		return r
	}
	config := judge.Config{
		DecisionModel: judges.DecisionModel, LLM: judges.LLM, Threshold: o.judges.Threshold,
		CacheSize:     -1, // every repeat has to be judged
		MaxConcurrent: o.concurrency,
		Timeout:       o.judges.Timeout(),
	}
	if definitions != nil { // a nil *crd.Files in the interface wouldn't be nil
		config.Schemas = definitions
	}
	engine, err := judge.New(config)
	if err != nil {
		r.problem("", 0, err.Error())
		return r
	}
	r.Examples = judgeAll(ctx, engine, examples, o)
	r.Summary.Requests = judges.Requests()
	return r
}

func judgeAll(ctx context.Context, engine *judge.Engine, examples []example, o options) []exampleResult {
	results := make([]exampleResult, len(examples))
	slots := make(chan struct{}, o.concurrency)
	var wg sync.WaitGroup
	for i, e := range examples {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			// One after the other: the engine judges identical manifests only once
			// if they arrive at the same time.
			for range o.repeats {
				input := judge.Input{Object: e.object, HasStatusSubresource: e.hasStatus, Rules: e.rules}
				judged, err := engine.Judge(ctx, input)
				e.add(judged, err)
			}
			results[i] = e.exampleResult
		})
	}
	wg.Wait()
	return results
}
