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
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/crd"
	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/kinds"
	"github.com/vfarcic/dot-policy/internal/manifest"
	"github.com/vfarcic/dot-policy/internal/match"
	"github.com/vfarcic/dot-policy/internal/rulefile"
)

// The subfolders of the examples, which are also the expected answers.
const (
	admit  = "admit"
	reject = "reject"
)

func loadRules(ctx context.Context, paths []string, r *report) []policyv1alpha1.Rule {
	var rules []policyv1alpha1.Rule
	files := map[string]string{} // by rule
	for _, path := range paths {
		read, err := rulefile.Read(ctx, path)
		if err != nil {
			r.problem(path, 0, err.Error())
			continue
		}
		for _, rule := range read {
			if other, ok := files[rule.Name]; ok {
				r.problem(path, 0, fmt.Sprintf("the rule %s is already in %s", rule.Name, other))
				continue
			}
			files[rule.Name] = path
			rules = append(rules, rule)
		}
	}
	return rules
}

// example is a manifest with what is needed to judge it. Only object and rules
// reach the judges: the file's path and the comments in it say what the answer
// should be.
type example struct {
	exampleResult
	object    map[string]any
	hasStatus bool
	rules     []judge.Rule
}

type loader struct {
	options
	rules    []policyv1alpha1.Rule
	crds     *crd.Files // optional
	report   *report
	examples []example
}

func (l *loader) load() []example {
	entries, err := os.ReadDir(l.options.examples)
	if err != nil {
		l.report.problem("", 0, "-examples: "+err.Error())
		return nil
	}
	for _, entry := range entries {
		name := entry.Name()
		switch {
		case name == admit || name == reject:
			l.walk(name)
		case (entry.IsDir() || manifest.IsFile(name)) && !l.isInput(filepath.Join(l.options.examples, name)):
			// Not ignored: it could be a misspelled folder.
			l.report.problem(name, 0, "it is neither in admit nor in reject, so it isn't an example")
		}
	}
	if len(l.examples) == 0 && len(l.report.Problems) == 0 {
		l.report.problem("", 0, "there are no examples in "+l.options.examples)
	}
	for _, rule := range l.rules {
		tests := func(e example) bool {
			return slices.ContainsFunc(e.rules, func(r judge.Rule) bool { return r.Name == rule.Name })
		}
		if !slices.ContainsFunc(l.examples, tests) {
			l.report.UntestedRules = append(l.report.UntestedRules, rule.Name)
		}
	}
	return l.examples
}

// isInput reports whether the path is one of the rule files or the folder with
// CRDs, which may be next to the examples.
func (l *loader) isInput(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(append([]string{l.options.crds}, l.options.rules...), func(input string) bool {
		other, err := os.Stat(input)
		return err == nil && os.SameFile(info, other)
	})
}

// walk loads the examples in admit or reject.
func (l *loader) walk(folder string) {
	root := l.options.examples
	err := filepath.WalkDir(filepath.Join(root, folder), func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		file, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		if info, err := os.Stat(path); err != nil {
			return err
		} else if info.IsDir() || file == folder {
			l.report.problem(file, 0, "it has to be a folder, not a file or a link")
			return nil
		}
		if !manifest.IsFile(path) {
			return nil
		}
		rule := ""
		if folder == reject {
			if rule, err = l.brokenRule(file); err != nil {
				l.report.problem(file, 0, err.Error())
				return nil
			}
		}
		l.read(path, file, folder, rule)
		return nil
	})
	if err != nil {
		l.report.problem(folder, 0, err.Error())
	}
}

// brokenRule returns the rule that an example in reject has to violate: the one the
// subfolder is named after, or the only one.
func (l *loader) brokenRule(file string) (string, error) {
	parts := strings.Split(filepath.ToSlash(file), "/")
	if len(parts) == 2 {
		if len(l.rules) == 1 {
			return l.rules[0].Name, nil
		}
		return "", fmt.Errorf("several rules are given: move it to %s/<name of the rule it violates>/", reject)
	}
	name := parts[1]
	if !slices.ContainsFunc(l.rules, func(r policyv1alpha1.Rule) bool { return r.Name == name }) {
		return "", fmt.Errorf("the folder %s/%s isn't named after one of the given rules", reject, name)
	}
	return name, nil
}

func (l *loader) read(path, file, expected, rule string) {
	objects, err := manifest.ReadFile(path)
	if err != nil {
		l.report.problem(file, 0, err.Error())
		return
	}
	if len(objects) == 0 {
		l.report.problem(file, 0, "there is no manifest in the file")
	}
	for i, object := range objects {
		e := example{
			object: object, File: file, Document: i + 1, only: len(objects) == 1, Expected: expected, Rule: rule,
		}
		if err := l.match(&e); err != nil {
			l.report.problem(file, i+1, err.Error())
			continue
		}
		l.examples = append(l.examples, e)
	}
}

// match finds the rules that cover the example. It is an error if the example
// wouldn't test anything.
func (l *loader) match(e *example) error {
	u := unstructured.Unstructured{Object: e.object}
	gvk := u.GroupVersionKind()
	kind, err := l.kind(gvk)
	if err != nil {
		return err
	}
	e.Kind, e.Name, e.hasStatus = gvk.Kind, u.GetName(), kind.HasStatus
	resource := match.Resource{Group: gvk.Group, Resource: kind.Resource, Namespaced: kind.Namespaced}
	where := fmt.Sprintf("%s in the API group %q", kind.Resource, gvk.Group)
	if kind.Namespaced {
		resource.Namespace = u.GetNamespace()
		if resource.Namespace == "" {
			resource.Namespace = "default" // where kubectl would create it
		}
		where += fmt.Sprintf(" and the namespace %q", resource.Namespace)
	}
	// dot-policy's own namespace is known only once it is installed.
	excluded := match.DefaultExcludedNamespaces("")
	for _, rule := range l.rules {
		if match.Covers(rule.Spec.Match, resource, excluded) {
			e.rules = append(e.rules, judge.RuleFrom(&rule))
		}
	}
	covered := func(r judge.Rule) bool { return r.Name == e.Rule }
	switch {
	case !match.Covers(policyv1alpha1.RuleMatch{APIGroups: []string{"*"}}, resource, nil):
		return fmt.Errorf("it tests nothing: %s are never judged, whatever a rule covers", where)
	case len(e.rules) == 0:
		return fmt.Errorf("it tests nothing: no rule covers %s", where)
	case e.Rule != "" && !slices.ContainsFunc(e.rules, covered):
		return fmt.Errorf("it can't be rejected by %s, which doesn't cover %s", e.Rule, where)
	}
	return nil
}

func (l *loader) kind(gvk schema.GroupVersionKind) (kinds.Kind, error) {
	if gvk.Version == "" || gvk.Kind == "" {
		return kinds.Kind{}, fmt.Errorf("it needs an apiVersion and a kind")
	}
	if l.crds != nil {
		if kind, ok := l.crds.Kind(gvk); ok {
			return kind, nil
		}
	}
	if kind, ok := kinds.BuiltIn(gvk); ok {
		return kind, nil
	}
	if gvk == (schema.GroupVersionKind{Version: "v1", Kind: "List"}) {
		return kinds.Kind{}, fmt.Errorf("a List isn't a resource: separate its items with ---")
	}
	return kinds.Kind{}, fmt.Errorf("unknown kind %s in %s: it isn't built into Kubernetes, and no "+
		"CustomResourceDefinition in the -crds folder serves it", gvk.Kind, gvk.GroupVersion())
}
