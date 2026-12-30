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

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/crd"
	"github.com/vfarcic/dot-policy/internal/kinds"
	"github.com/vfarcic/dot-policy/internal/manifest"
	"github.com/vfarcic/dot-policy/internal/match"
	"github.com/vfarcic/dot-policy/internal/rulefile"
)

// Labels in labels.json. A pair of manifest and rule without a label should be admitted.
const (
	labelDeny      = "deny"
	labelAllow     = "allow"
	labelAmbiguous = "amb"
)

// testCase is a manifest with the expected answers.
type testCase struct {
	ID string `json:"id"`
	// First says that it is from the first experiment.
	First bool `json:"first"`
	// Wide adds it to the scenario "wide".
	Wide     bool              `json:"wide"`
	Manifest string            `json:"manifest"`
	Group    string            `json:"group"`
	Labels   map[string]string `json:"labels"`

	object   *unstructured.Unstructured
	gvr      schema.GroupVersionResource
	resource match.Resource
}

func (c *testCase) expected(rule string) string {
	if label, ok := c.Labels[rule]; ok {
		return label
	}
	return labelAllow
}

// Who wrote a rule.
const (
	originFirst     = "first experiment"
	originOwn       = "own"
	originPublished = "published"
)

type data struct {
	cases []*testCase
	rules []policyv1alpha1.Rule
}

func origin(rule *policyv1alpha1.Rule) string {
	switch source := rule.Annotations["source"]; {
	case strings.HasPrefix(source, "https://"):
		return originPublished
	case strings.HasPrefix(source, "The first experiment"):
		return originFirst
	}
	return originOwn
}

func load(ctx context.Context, dir, only string) (*data, error) {
	d := &data{}
	var err error
	if d.rules, err = rulefile.Read(ctx, filepath.Join(dir, "rules.yaml")); err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, rule := range d.rules {
		names[rule.Name] = true
	}
	encoded, err := os.ReadFile(filepath.Join(dir, "labels.json"))
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(encoded, &d.cases); err != nil {
		return nil, fmt.Errorf("labels.json: %w", err)
	}
	if only != "" {
		wanted := strings.Split(only, ",")
		d.cases = slices.DeleteFunc(d.cases, func(c *testCase) bool { return !slices.Contains(wanted, c.ID) })
		if len(d.cases) != len(wanted) {
			return nil, errors.New("-only names a manifest that doesn't exist")
		}
	}
	var definitions []*crd.Files
	for _, folder := range []string{"../2026-12-admission/crds", "crds"} {
		files, err := crd.ReadFiles(filepath.Join(dir, folder))
		if err != nil {
			return nil, err
		}
		definitions = append(definitions, files)
	}
	for _, c := range d.cases {
		for rule, label := range c.Labels {
			if !names[rule] || label != labelDeny && label != labelAmbiguous {
				return nil, fmt.Errorf("%s: the label %s: %s is wrong", c.ID, rule, label)
			}
		}
		if err := c.read(dir, definitions); err != nil {
			return nil, fmt.Errorf("%s: %w", c.ID, err)
		}
	}
	return d, nil
}

func (c *testCase) read(dir string, definitions []*crd.Files) error {
	objects, err := manifest.ReadFile(filepath.Join(dir, c.Manifest))
	if err != nil {
		return err
	}
	if len(objects) != 1 {
		return errors.New("the file has to have one manifest")
	}
	c.object = &unstructured.Unstructured{Object: objects[0]}
	gvk := c.object.GroupVersionKind()
	kind, ok := kinds.BuiltIn(gvk)
	for _, files := range definitions {
		if !ok {
			kind, ok = files.Kind(gvk)
		}
	}
	if !ok {
		return fmt.Errorf("%s is unknown", gvk)
	}
	c.gvr = gvk.GroupVersion().WithResource(kind.Resource)
	c.resource = match.Resource{
		Group: gvk.Group, Resource: kind.Resource, Namespaced: kind.Namespaced, Namespace: c.object.GetNamespace(),
	}
	return nil
}

// customGroups are the API groups that aren't Kubernetes' own.
func (d *data) customGroups() []string {
	groups := map[string]bool{}
	for _, c := range d.cases {
		if !kinds.IsBuiltInGroup(c.gvr.Group) {
			groups[c.gvr.Group] = true
		}
	}
	return slices.Sorted(maps.Keys(groups))
}

// scenario is a set of rules and manifests.
type scenario struct {
	name string
	// onlyFirst leaves out the manifests that the first experiment doesn't have, except for
	// those that are wide.
	onlyFirst, wide bool
	// firstRules leaves out the other rules.
	firstRules bool
	// everywhere lets every rule cover everything.
	everywhere bool
	mode       policyv1alpha1.RuleMode
}

const auditScenario = "audit"

var scenarios = []scenario{
	// Like the evaluation without a cluster
	{name: "six", onlyFirst: true, firstRules: true, everywhere: true, mode: policyv1alpha1.EnforceMode},
	// The same with all rules in each request, and with some manifests made for the new rules
	{name: "wide", onlyFirst: true, wide: true, everywhere: true, mode: policyv1alpha1.EnforceMode},
	// As it is meant to be used
	{name: "scoped", mode: policyv1alpha1.EnforceMode},
	// The script changes the manager for these.
	{name: "without-llm-50", mode: policyv1alpha1.EnforceMode},
	{name: "without-llm-70", mode: policyv1alpha1.EnforceMode},
	{name: "warn", mode: policyv1alpha1.AuditMode},
	{name: auditScenario, mode: policyv1alpha1.AuditMode},
}

type planned struct {
	scenario scenario
	runs     int
}

func parseScenarios(list string) ([]planned, error) {
	var plans []planned
	for entry := range strings.SplitSeq(list, ",") {
		name, number, repeated := strings.Cut(entry, ":")
		i := slices.IndexFunc(scenarios, func(s scenario) bool { return s.name == name })
		if i < 0 {
			return nil, fmt.Errorf("there is no scenario %q", name)
		}
		runs := 1
		if repeated {
			var err error
			if runs, err = strconv.Atoi(number); err != nil || runs < 1 || runs > 20 {
				return nil, fmt.Errorf("%q isn't a number of runs", number)
			}
		}
		if name == auditScenario && runs > 1 {
			return nil, errors.New("audit remembers its verdicts, so it can't be repeated")
		}
		if slices.ContainsFunc(plans, func(p planned) bool { return p.scenario.name == name }) {
			return nil, fmt.Errorf("the scenario %q is there twice", name)
		}
		plans = append(plans, planned{scenarios[i], runs})
	}
	return plans, nil
}

func (d *data) rulesOf(s scenario) []policyv1alpha1.Rule {
	var rules []policyv1alpha1.Rule
	for _, rule := range d.rules {
		if s.firstRules && origin(&rule) != originFirst {
			continue
		}
		rule = *rule.DeepCopy()
		rule.Spec.Mode = s.mode
		if s.everywhere {
			rule.Spec.Match = policyv1alpha1.RuleMatch{APIGroups: []string{"*"}}
		}
		rules = append(rules, rule)
	}
	return rules
}

func (d *data) casesOf(s scenario) []*testCase {
	var cases []*testCase
	for _, c := range d.cases {
		if c.First || !s.onlyFirst || s.wide && c.Wide {
			cases = append(cases, c)
		}
	}
	return cases
}

func covering(rules []policyv1alpha1.Rule, c *testCase) []string {
	var names []string
	for _, rule := range rules {
		if match.Covers(rule.Spec.Match, c.resource, match.DefaultExcludedNamespaces("")) {
			names = append(names, rule.Name)
		}
	}
	return names
}

// violated reports whether the manifest violates one of the rules.
func (c *testCase) violated(rules []string) bool {
	return slices.ContainsFunc(rules, func(rule string) bool { return c.expected(rule) == labelDeny })
}

// What the calls of the first evaluation cost, rounded up. The meter counts the real costs.
const (
	costJev = 0.0003
	costLLM = 0.0008
	// flagged is the part of the manifests without a violation that the LLM is asked about.
	flagged = 0.3
	// Audit also judges what a new cluster has by itself, such as its ClusterRoles.
	clusterObjects        = 200
	clusterObjectsFlagged = 80
)

func (d *data) plan(o options, out io.Writer) error {
	plans, err := parseScenarios(o.scenarios)
	if err != nil {
		return err
	}
	var judgments, reviews int
	for _, p := range plans {
		rules, covered, violating, most := d.rulesOf(p.scenario), 0, 0, 0
		for _, c := range d.casesOf(p.scenario) {
			names := covering(rules, c)
			if len(names) == 0 {
				continue
			}
			covered++
			most = max(most, len(names))
			if c.violated(names) {
				violating++
			}
		}
		llm := violating + int(flagged*float64(covered-violating))
		if strings.HasPrefix(p.scenario.name, "without-llm") {
			llm = 0
		}
		if p.scenario.name == auditScenario {
			covered += clusterObjects
			llm += clusterObjectsFlagged
		}
		if _, err := fmt.Fprintf(out, "%-15s %d run(s) x %3d objects that %d rules cover, "+
			"up to %d rules at once; about %d go to the LLM\n",
			p.scenario.name, p.runs, covered, len(rules), most, llm); err != nil {
			return err
		}
		judgments += p.runs * covered
		reviews += p.runs * llm
	}
	calls := judgments + reviews
	if _, err := fmt.Fprintf(out, "Expected: %d judgments, about %d calls to the judges and up to $%.2f with real ones\n",
		judgments, calls, float64(judgments)*costJev+float64(reviews)*costLLM); err != nil {
		return err
	}
	if calls > o.maxCalls {
		return fmt.Errorf("that is more than the limit of %d calls; choose fewer manifests or scenarios, or raise it",
			o.maxCalls)
	}
	return nil
}
