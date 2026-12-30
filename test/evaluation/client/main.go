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

// Command client sends labeled manifests to a cluster with dot-policy and compares what
// happens with the labels. It is the part of hack/evaluate-cluster.sh that talks to the
// Kubernetes API. The script creates the cluster and calls the subcommands in order.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stdout)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "evaluation:", err)
		os.Exit(1)
	}
}

type options struct {
	data, only, scenarios, kubeconfig, out string
	repeat, maxCalls                       int
	fake                                   bool
}

const usage = `usage: client COMMAND [flags]
  plan       says how many judgments the scenarios need, and fails if that is above -max-calls
  groups     prints the API groups of all custom resources, for the permissions of audit
  preflight  sends every manifest before there are rules, to find invalid ones
  rules      replaces the rules in the cluster with those of a scenario
  admission  sends the manifests of a scenario
  audit      creates objects and waits until audit has judged them
  summary    compares the results with the labels`

func run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	var o options
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.StringVar(&o.data, "data", "research/2026-12-cluster", "folder with rules.yaml, labels.json, manifests and crds")
	flags.StringVar(&o.only, "only", "", "comma-separated IDs of manifests; all of them if empty")
	flags.StringVar(&o.scenarios, "scenarios", "",
		"comma-separated scenarios, each with an optional number of runs: scoped:3")
	flags.StringVar(&o.kubeconfig, "kubeconfig", "", "of the cluster made for the evaluation")
	flags.StringVar(&o.out, "out", "", "folder for the results")
	flags.IntVar(&o.repeat, "repeat", 1, "number of this run of the scenario")
	flags.IntVar(&o.maxCalls, "max-calls", 0, "limit on calls to the judges")
	flags.BoolVar(&o.fake, "fake", false, "mark the violating manifests for the fake judges")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if args[0] == "groups" {
		// All CRDs are installed, so audit has to read them all, or it never finishes.
		o.only = ""
	}
	d, err := load(ctx, o.data, o.only)
	if err != nil {
		return err
	}
	switch args[0] {
	case "plan":
		return d.plan(o, out)
	case "groups":
		_, err := fmt.Fprintln(out, strings.Join(d.customGroups(), ","))
		return err
	case "summary":
		return summarize(d, o, out)
	}
	c, err := connect(o.kubeconfig)
	if err != nil {
		return err
	}
	if args[0] == "preflight" {
		return c.preflight(ctx, d, o, out)
	}
	plans, err := parseScenarios(o.scenarios)
	if err != nil || len(plans) != 1 {
		return errors.Join(err, errors.New("this needs exactly one scenario"))
	}
	s := plans[0].scenario
	switch args[0] {
	case "rules":
		return c.replaceRules(ctx, d.rulesOf(s))
	case "admission":
		return c.admission(ctx, d, s, o, out)
	case "audit":
		return c.audit(ctx, d, s, o, out)
	}
	return errors.New(usage)
}
