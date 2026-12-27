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
	"path"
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
	for _, file := range paths {
		read, err := rulefile.Read(ctx, file)
		if err != nil {
			r.problem(file, 0, err.Error())
			continue
		}
		for _, rule := range read {
			if other, ok := files[rule.Name]; ok {
				r.problem(file, 0, fmt.Sprintf("the rule %s is already in %s", rule.Name, other))
				continue
			}
			files[rule.Name] = file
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
	// root is the folder with the examples. It doesn't follow links that leave it.
	root *os.Root
}

func (l *loader) load() []example {
	root, err := os.OpenRoot(l.options.examples)
	if err != nil {
		l.report.problem("", 0, "-examples: "+err.Error())
		return nil
	}
	defer func() { _ = root.Close() }()
	l.root = root
	entries, err := os.ReadDir(l.options.examples)
	if err != nil {
		l.report.problem("", 0, "-examples: "+err.Error())
		return nil
	}
	for _, entry := range entries {
		name := entry.Name()
		if name == admit || name == reject {
			l.walk(name)
			continue
		}
		if l.isInput(filepath.Join(l.options.examples, name)) {
			continue
		}
		info, err := root.Stat(name) // not entry, which doesn't follow links
		switch {
		case err != nil:
			l.report.problem(name, 0, unreadable(entry, err))
		case info.IsDir() || manifest.IsFile(name):
			// Not ignored: it could be a misspelled folder.
			l.report.problem(name, 0, "it is neither in admit nor in reject, so it isn't an example")
		default:
			l.ignored(name)
		}
	}
	if len(l.report.Problems) > 0 {
		return nil
	}
	if len(l.examples) == 0 {
		l.report.problem("", 0, "there are no examples in "+l.options.examples)
	}
	l.checkRules()
	return l.examples
}

// checkRules warns about rules that the examples don't test, or only half.
func (l *loader) checkRules() {
	for _, rule := range l.rules {
		covers := func(e example) bool {
			return slices.ContainsFunc(e.rules, func(r judge.Rule) bool { return r.Name == rule.Name })
		}
		admits := func(e example) bool { return e.Expected == admit && covers(e) }
		rejects := func(e example) bool { return e.Rule == rule.Name }
		if !slices.ContainsFunc(l.examples, covers) {
			l.report.warnRule(rule.Name, "no example tests the rule "+rule.Name)
			continue
		}
		if !slices.ContainsFunc(l.examples, admits) {
			l.report.warnRule(rule.Name, fmt.Sprintf(
				"the rule %s has no example in %s, so nothing shows that it admits anything", rule.Name, admit))
		}
		if !slices.ContainsFunc(l.examples, rejects) {
			l.report.warnRule(rule.Name, fmt.Sprintf(
				"the rule %s has no example in %s, so nothing shows that it rejects anything", rule.Name, reject))
		}
	}
}

// unreadable explains why Stat failed.
func unreadable(entry fs.DirEntry, err error) string {
	if entry.Type()&fs.ModeSymlink != 0 {
		return "the link is broken or leaves the folder with the examples: " + err.Error()
	}
	return err.Error()
}

// ignored warns about a file that isn't used but was probably meant to be.
func (l *loader) ignored(file string) {
	if manifest.LooksLikeManifest(l.root.FS(), file) {
		l.report.warnFile(file, "it looks like a manifest, but it is ignored: only .yaml, .yml and .json files are examples")
	}
}

// isInput reports whether name is one of the rule files or the folder with
// CRDs, which may be next to the examples.
func (l *loader) isInput(name string) bool {
	info, err := os.Stat(name)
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
	if info, err := l.root.Lstat(folder); err != nil {
		l.report.problem(folder, 0, err.Error())
		return
	} else if !info.IsDir() {
		l.report.problem(folder, 0, notFolder)
		return
	}
	var folders []string
	used := map[string]bool{} // folders with examples, at any depth
	err := fs.WalkDir(l.root.FS(), folder, func(file string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if path.Dir(file) == reject && !l.isRule(path.Base(file)) {
				l.report.problem(file, 0, "the folder isn't named after one of the given rules")
				return fs.SkipDir
			}
			folders = append(folders, file)
			return nil
		}
		info, err := l.root.Stat(file)
		switch {
		case err != nil:
			l.report.problem(file, 0, unreadable(entry, err))
			return nil
		case info.IsDir():
			l.report.problem(file, 0, notFolder)
			return nil
		case !manifest.IsFile(file):
			l.ignored(file)
			return nil
		}
		for parent := path.Dir(file); parent != "."; parent = path.Dir(parent) {
			used[parent] = true
		}
		rule := ""
		if folder == reject {
			if rule, err = l.brokenRule(file); err != nil {
				l.report.problem(file, 0, err.Error())
				return nil
			}
		}
		l.read(file, folder, rule)
		return nil
	})
	if err != nil {
		l.report.problem(folder, 0, err.Error())
	}
	for _, f := range folders {
		if !used[f] && (f == folder || used[path.Dir(f)]) { // the outermost one is enough
			l.report.warnFile(f, "there are no examples in the folder")
		}
	}
}

const notFolder = "it has to be a folder, not a file or a link"

func (l *loader) isRule(name string) bool {
	return slices.ContainsFunc(l.rules, func(r policyv1alpha1.Rule) bool { return r.Name == name })
}

// brokenRule returns the rule that an example in reject has to violate: the one the
// subfolder is named after, or the only one.
func (l *loader) brokenRule(file string) (string, error) {
	parts := strings.Split(file, "/")
	if len(parts) > 2 {
		return parts[1], nil // walk checks the name
	}
	if len(l.rules) == 1 {
		return l.rules[0].Name, nil
	}
	return "", fmt.Errorf("several rules are given: move it to %s/<name of the rule it violates>/", reject)
}

func (l *loader) read(file, expected, rule string) {
	objects, err := manifest.ReadFS(l.root.FS(), file)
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
	if kind, ok := kinds.BuiltIn(gvk); ok { // first: no file may redefine one
		return kind, nil
	}
	if l.crds != nil {
		if kind, ok := l.crds.Kind(gvk); ok {
			return kind, nil
		}
	}
	if gvk == (schema.GroupVersionKind{Version: "v1", Kind: "List"}) {
		return kinds.Kind{}, fmt.Errorf("a List isn't a resource: separate its items with ---")
	}
	return kinds.Kind{}, fmt.Errorf("unknown kind %s in %s: it isn't built into Kubernetes, and no "+
		"CustomResourceDefinition in the -crds folder serves it", gvk.Kind, gvk.GroupVersion())
}
