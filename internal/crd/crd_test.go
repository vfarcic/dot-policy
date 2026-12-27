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

package crd

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/yaml"

	"github.com/vfarcic/dot-policy/internal/kinds"
)

const group = "example.com"

const definition = `
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: dbs.example.com}
spec:
  group: example.com
  scope: Namespaced
  names: {kind: DB, plural: dbs}
  versions:
  - name: v1
    schema:
      openAPIV3Schema:
        type: object
        description: A database.
        properties:
          apiVersion: {type: string}
          metadata: {type: object}
          status: {type: object, properties: {phase: {type: string}}}
          spec:
            type: object
            properties:
              size: {type: string, enum: [s, l], default: s, description: "s is 2 vCPUs,\n  l is 8"}
              region: {type: string, description: Where it runs}
              backup: {type: object, properties: {hidden: {type: string}}}
              users: {type: array, items: {type: object, properties: {name: {type: string}, role: {type: string}}}}
              tags: {type: object, additionalProperties: {type: string}}
  - name: v2
    schema: {openAPIV3Schema: {type: object}}
`

func read(t *testing.T, content string) (*Files, error) {
	t.Helper()
	dir := t.TempDir()
	for name, text := range map[string]string{"db.yaml": content, "README.md": "ignored"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return ReadFiles(dir)
}

func TestReadFiles(t *testing.T) {
	files, err := read(t, definition)
	if err != nil {
		t.Fatal(err)
	}
	for kind, want := range map[schema.GroupVersionKind]bool{
		{Group: group, Version: "v1", Kind: "DB"}: true,
		{Group: group, Version: "v2", Kind: "DB"}: true,
		{Group: group, Version: "v3", Kind: "DB"}: false,
		{Version: "v1", Kind: "Pod"}:              false,
	} {
		got, err := files.Schema(t.Context(), kind)
		if err != nil || (got != nil) != want {
			t.Errorf("Schema(%v) = %v, %v", kind, got, err)
		}
	}
	for name, content := range map[string]string{"another kind": "{apiVersion: v1, kind: Pod}", "not YAML": "a: b: c"} {
		if _, err := read(t, content); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := ReadFiles(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a missing directory was accepted")
	}
}

func TestIgnoredFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "more"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("more", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"db.yaml": definition, "db.yaml.txt": "", "db": definition, "README.md": definition, "notes.txt": "x",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := ReadFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"db", "db.yaml.txt", "link", "more"}
	for i, name := range want {
		want[i] = filepath.Join(dir, name)
	}
	if !slices.Equal(files.Ignored, want) {
		t.Errorf("ignored = %q, want %q", files.Ignored, want)
	}
}

func TestKind(t *testing.T) {
	const cache = "Cache"
	const more = `
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
spec:
  group: example.com
  scope: Namespaced
  names: {kind: Cache, plural: caches}
  versions:
  - {name: v1, served: true, subresources: {status: {}}, schema: {openAPIV3Schema: {type: object}}}
  - {name: v2, served: true, schema: {openAPIV3Schema: {type: object}}}
  - {name: v0, served: false, schema: {openAPIV3Schema: {type: object}}}
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
spec: {group: example.com, scope: Cluster, names: {kind: Zone, plural: zones}, versions: [{name: v1, served: true}]}
`
	files, err := read(t, definition+more)
	if err != nil {
		t.Fatal(err)
	}
	for gvk, want := range map[schema.GroupVersionKind]kinds.Kind{
		{Group: group, Version: "v1", Kind: cache}:  {Resource: "caches", Namespaced: true, HasStatus: true},
		{Group: group, Version: "v2", Kind: cache}:  {Resource: "caches", Namespaced: true},
		{Group: group, Version: "v1", Kind: "Zone"}: {Resource: "zones"},
	} {
		if got, ok := files.Kind(gvk); !ok || got != want {
			t.Errorf("%s = %+v, %v", gvk, got, ok)
		}
	}
	if got, ok := files.Kind(schema.GroupVersionKind{Group: group, Version: "v0", Kind: cache}); ok {
		t.Errorf("a version that isn't served = %+v", got)
	}
	if _, err := read(t, definition+"\n---\n{kind: Pod}"); err == nil {
		t.Error("another kind after a CRD was accepted")
	}
}

func TestReadFilesRejects(t *testing.T) {
	replace := func(old, replacement string) string { return strings.Replace(definition, old, replacement, 1) }
	for name, tt := range map[string]struct{ content, want string }{
		"API version": {replace("apiextensions.k8s.io/v1", "apiextensions.k8s.io/v1beta1"), "not a CustomResourceDefinition"},
		"no group":    {replace("group: example.com", ""), "spec.group"},
		"no kind":     {replace("kind: DB, ", ""), "spec.names.kind"},
		"no plural":   {replace(", plural: dbs", ""), "spec.names.plural"},
		"no scope":    {replace("scope: Namespaced", ""), "spec.scope must be"},
		"misspelled":  {replace("scope: Namespaced", "scope: namespaced"), `not "namespaced"`},
		"twice":       {definition + "---" + definition, "document 2: the kind DB.example.com is already defined"},
		"same plural": {definition + "---" + replace("kind: DB", "kind: Other"), "the plural dbs.example.com is already"},
		"end marker":  {definition + "..." + definition, "something follows it"},
		"core kind": {"apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\n" +
			"spec: {group: '', scope: Cluster, names: {kind: ConfigMap, plural: configmaps}, versions: [{name: v1, served: true}]}",
			"spec.group"},
		"built-in kind": {"apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\n" +
			"spec: {group: apps, scope: Cluster, names: {kind: Deployment, plural: deployments}, versions: [{name: v1}]}",
			"is built into Kubernetes"},
		"unknown version of a built-in kind": {"apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\n" +
			"spec: {group: apps, scope: Cluster, names: {kind: Deployment, plural: deployments}, versions: [{name: v9}]}",
			"Deployment.apps is built into Kubernetes"},
	} {
		if _, err := read(t, tt.content); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tt.want)
		}
	}
}

func TestDescribe(t *testing.T) {
	files, err := read(t, definition)
	if err != nil {
		t.Fatal(err)
	}
	s, err := files.Schema(t.Context(), schema.GroupVersionKind{Group: group, Version: "v1", Kind: "DB"})
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	manifest := `{metadata: {name: x}, spec: {size: l, users: [{name: userValue}, {role: roleValue}], tags: {tagKey: tagValue}}}`
	if err := yaml.Unmarshal([]byte(manifest), &obj); err != nil {
		t.Fatal(err)
	}
	want := strings.TrimSpace(`
(kind): A database.
spec (object)
spec.size (string, default "s", one of "s" "l"): s is 2 vCPUs, l is 8
spec.tags (object)
spec.tags.* (string)
spec.users (array)
spec.users[] (object)
spec.users[].name (string)
spec.users[].role (string)
spec.backup (object)
spec.region (string): Where it runs`)
	if got := Describe(t.Context(), obj, s, 10_000); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}

	// Descriptions of fields that aren't set go first.
	short := Describe(t.Context(), obj, s, len(want)-1)
	if !strings.Contains(short, "l is 8") || !strings.HasSuffix(short, "spec.region (string)") {
		t.Errorf("shortened to\n%s", short)
	}
	truncated := Describe(t.Context(), obj, s, 100)
	if len(truncated) > 100 || !strings.HasSuffix(truncated, omitted) {
		t.Errorf("truncated to %d bytes:\n%s", len(truncated), truncated)
	}
	if got := Describe(t.Context(), obj, nil, 100); got != "" {
		t.Errorf("without a schema: %q", got)
	}
}
