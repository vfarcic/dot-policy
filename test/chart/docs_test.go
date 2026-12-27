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

package chart

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"
)

const (
	root      = "../../"
	readme    = "README.md"
	docsPages = 9
)

var (
	fence    = regexp.MustCompile("(?ms)^( *)```(\\w*)\n(.*?)^ *```$")
	inline   = regexp.MustCompile("`([^`\n]+)`")
	link     = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	heading  = regexp.MustCompile(`(?m)^#+ (.+)$`)
	unlinked = regexp.MustCompile(`[^\p{L}\p{N}_ -]`)
)

// page is a Markdown file. text has no code blocks.
type page struct{ text, whole string }

func readPage(t *testing.T, path string) page {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return page{text: fence.ReplaceAllString(string(data), ""), whole: string(data)}
}

// userPages returns the README and docs/ by path.
func userPages(t *testing.T) map[string]page {
	t.Helper()
	files, err := filepath.Glob(root + "docs/*.md")
	if err != nil || len(files) < docsPages {
		t.Fatalf("files = %v, %v", files, err)
	}
	pages := map[string]page{}
	for _, file := range append(files, root+readme) {
		pages[file] = readPage(t, file)
	}
	return pages
}

// anchors returns those that GitHub makes from the headings.
func (p page) anchors() []string {
	headings := heading.FindAllStringSubmatch(p.text, -1)
	anchors := make([]string, 0, len(headings))
	for _, h := range headings {
		anchor := unlinked.ReplaceAllString(strings.ToLower(h[1]), "")
		anchors = append(anchors, strings.ReplaceAll(anchor, " ", "-"))
	}
	return anchors
}

func TestDocumentation(t *testing.T) {
	t.Run("links", testLinks)
	t.Run("examples", testExamples)
	t.Run("names", testNames)
}

func testLinks(t *testing.T) {
	files := []string{root + "CLAUDE.md"}
	for _, pattern := range []string{"prds/*.md", "research/*/*.md"} {
		found, err := filepath.Glob(root + pattern)
		if err != nil || len(found) == 0 {
			t.Fatalf("%s: %v, %v", pattern, found, err)
		}
		files = append(files, found...)
	}
	pages := userPages(t)
	for _, file := range files {
		pages[file] = readPage(t, file)
	}
	for file, p := range pages {
		for _, l := range link.FindAllStringSubmatch(inline.ReplaceAllString(p.text, "code"), -1) {
			if strings.HasPrefix(l[1], "https://") {
				continue
			}
			path, anchor, hasAnchor := strings.Cut(l[1], "#")
			target := file
			if path != "" {
				target = filepath.Join(filepath.Dir(file), path)
			}
			if _, err := os.Stat(target); err != nil {
				t.Errorf("%s: %s doesn't exist", file, l[1])
			} else if hasAnchor && !slices.Contains(readPage(t, target).anchors(), anchor) {
				t.Errorf("%s: there is no heading for %s", file, l[1])
			}
		}
	}
}

// testExamples checks every example in YAML: objects with the API server, and values with
// the chart.
func testExamples(t *testing.T) {
	deleteCRDs := func() {
		for _, name := range crds {
			deleteCRD(t, name)
		}
	}
	deleteCRDs() // from other tests
	t.Cleanup(deleteCRDs)
	if output, err := run("kubectl", "apply", "--filename", chart+"/files/crds.yaml"); err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	chartValues := readValues(t)

	objects, values := 0, 0
	for file, p := range userPages(t) {
		for _, block := range fence.FindAllStringSubmatch(p.whole, -1) {
			if block[2] != "yaml" {
				continue
			}
			text := strings.ReplaceAll("\n"+block[3], "\n"+block[1], "\n")[1:]
			o := &object{}
			if err := yaml.UnmarshalStrict([]byte(text), &o.Object); err != nil {
				t.Errorf("%s: %v in\n%s", file, err, text)
				continue
			}
			switch {
			case o.GetAPIVersion() != "":
				objects++
				if o.GetNamespace() != "" {
					o.SetNamespace(namespace)
				}
				strict := client.FieldValidation(metav1.FieldValidationStrict)
				eventually(t, "the API server to accept the example in "+file, func() error {
					return k8s.Create(t.Context(), o.DeepCopy(), client.DryRunAll, strict)
				})
			case isPartOf(o.Object, chartValues):
				values++
				path := filepath.Join(t.TempDir(), "values.yaml")
				if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
				render(t, "--values="+path)
			case o.Object["rule"] != nil || o.Object["jobs"] != nil || strings.Contains(text, "ignoreDifferences:"):
				// The first sentence of the README, a workflow, and an Application of Argo CD
			default:
				t.Errorf("%s: nothing checks this example:\n%s", file, text)
			}
		}
	}
	if objects < 5 || values < 2 {
		t.Errorf("only %d objects and %d values were found", objects, values)
	}

	rule, err := os.ReadFile(root + "examples/databases-stay-internal/rule.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(readPage(t, root+readme).whole, string(rule)) {
		t.Error("the README shows another rule than the example it applies")
	}
}

func readValues(t *testing.T) map[string]any {
	t.Helper()
	data, err := os.ReadFile(chart + "/values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]any{}
	if err := yaml.Unmarshal(data, &values); err != nil {
		t.Fatal(err)
	}
	return values
}

func isPartOf(some, all map[string]any) bool {
	for key := range some {
		if _, ok := all[key]; !ok {
			return false
		}
	}
	return true
}

// testNames looks for flags, variables, values and metrics that don't exist.
func testNames(t *testing.T) {
	flags := map[string]bool{"help": true, "first-seed": true, "seeds": true} // the last two are of tests
	for _, command := range [][]string{
		{buildManager(t), "--help"},
		{"go", "run", root + "cmd/rule-test", "-help"}, {"go", "run", root + "cmd/evaluate", "-help"},
	} {
		output, _ := run(command[0], command[1:]...)
		found := regexp.MustCompile(`(?m)^  -(\S+)`).FindAllStringSubmatch(output, -1)
		if len(found) < 5 {
			t.Fatalf("%s has the flags %q:\n%s", command, found, output)
		}
		for _, f := range found {
			flags[f[1]] = true
		}
	}
	isFlag := func(name string) bool {
		prefix, isPrefix := strings.CutSuffix(name, "…")
		for f := range flags {
			if f == name || isPrefix && strings.HasPrefix(f, prefix) {
				return true
			}
		}
		return false
	}
	schema := map[string]any{}
	data, err := os.ReadFile(chart + "/values.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	isValue := func(path string) bool {
		s := schema
		for name := range strings.SplitSeq(path, ".") {
			var ok bool
			if s, ok, _ = unstructured.NestedMap(s, "properties", name); !ok {
				return false
			}
		}
		return true
	}
	metrics, err := os.ReadFile(root + "internal/metrics/metrics.go")
	if err != nil {
		t.Fatal(err)
	}

	aFlag := regexp.MustCompile(`(?:^| )-([a-z][a-z-]+…?)`)
	aVariable := regexp.MustCompile(`DOT_POLICY_[A-Z_]*[A-Z]`)
	aValue := regexp.MustCompile(`^([a-z]\w+)(\.\w+)+`)
	aMetric := regexp.MustCompile(`dot_policy_\w+`)
	chartValues := readValues(t)
	checked := map[string]int{}
	for file, p := range userPages(t) {
		for _, code := range inline.FindAllStringSubmatch(p.text, -1) {
			for _, f := range aFlag.FindAllStringSubmatch(code[1], -1) {
				checked["flags"]++
				if !isFlag(f[1]) {
					t.Errorf("%s: there is no flag -%s", file, f[1])
				}
			}
			for _, v := range aVariable.FindAllString(code[1], -1) {
				checked["variables"]++
				if !isFlag(strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(v, "DOT_POLICY_"), "_", "-"))) {
					t.Errorf("%s: no flag has the variable %s", file, v)
				}
			}
			if v := aValue.FindStringSubmatch(code[1]); v != nil && v[0] != "judges.env" && chartValues[v[1]] != nil {
				checked["values"]++
				if !isValue(v[0]) {
					t.Errorf("%s: the chart has no value %s", file, v[0])
				}
			}
			for _, m := range aMetric.FindAllString(code[1], -1) {
				checked["metrics"]++
				if !strings.Contains(string(metrics), `"`+strings.TrimSuffix(m, "_count")+`"`) {
					t.Errorf("%s: there is no metric %s", file, m)
				}
			}
		}
	}
	for what, least := range map[string]int{"flags": 30, "variables": 3, "values": 15, "metrics": 15} {
		if checked[what] < least {
			t.Errorf("only %d %s were found", checked[what], what)
		}
	}
}
