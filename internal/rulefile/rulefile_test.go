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

package rulefile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
)

const header = "apiVersion: policy.devopstoolkit.ai/v1alpha1\nkind: Rule\n"

func read(t *testing.T, content string) ([]policyv1alpha1.Rule, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rules.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return Read(t.Context(), path)
}

// The tests in api/v1alpha1 compare the validation with a real API server.

func TestRead(t *testing.T) {
	rules, err := read(t, header+"metadata: {name: a, namespace: ignored}\nspec: {rule: A., match: {apiGroups: [apps]}}\n---\n"+
		header+"metadata: {name: b}\nspec: {rule: B., thresholdPercent: 85, match: {apiGroups: [apps]}}\n")
	if err != nil || len(rules) != 2 {
		t.Fatalf("%d rules, %v", len(rules), err)
	}
	if a := rules[0]; a.Name != "a" || a.Spec.Severity != policyv1alpha1.SeverityMedium || a.Spec.Match.Resources[0] != "*" {
		t.Errorf("a = %+v", a)
	}
	if percent := rules[1].Spec.ThresholdPercent; percent == nil || *percent != 85 {
		t.Errorf("b = %+v", rules[1])
	}
}

func TestReadRejects(t *testing.T) {
	const spec = "\nspec: {rule: A., match: {apiGroups: [apps]}}"
	for name, tt := range map[string]struct{ content, want string }{
		"nothing":        {"", "no Rule"},
		"another kind":   {"apiVersion: v1\nkind: Pod", "not a Rule"},
		"a version":      {"apiVersion: policy.devopstoolkit.ai/v1\nkind: Rule", "not a Rule"},
		"no name":        {header + "metadata: {generateName: a}" + spec, "metadata.name is required"},
		"no metadata":    {header + strings.TrimSpace(spec), "metadata.name is required"},
		"invalid name":   {header + "metadata: {name: A_b}" + spec, "metadata.name"},
		"odd metadata":   {header + "metadata: text" + spec, "metadata"},
		"unknown fields": {header + "metadata: {name: a, nam: b}" + spec + "\nsepc: {}", "unknown fields: metadata.nam, sepc"},
		"misspelled": {header + "metadata: {name: a}\nspec: {rule: A., severty: low, match: {apiGroups: [apps]}}",
			"unknown fields: spec.severty"},
		"schema": {header + "metadata: {name: a}\nspec: {rule: A., match: {apiGroups: []}}", "spec.match.apiGroups"},
		"CEL":    {header + "metadata: {name: a}\nspec: {rule: A., match: {apiGroups: [openreports.io]}}", "would never apply"},
		"end marker": {header + "metadata: {name: a}" + spec + "\n...\n" + header + "metadata: {name: b}" + spec,
			"something follows it"},
		"second": {header + "metadata: {name: a}" + spec + "\n---\nkind: Pod", "document 2: not a Rule"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := read(t, tt.content); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want one with %q", err, tt.want)
			}
		})
	}
}
