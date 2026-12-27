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

package manifest

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestReadFile(t *testing.T) {
	tests := map[string]struct {
		content string
		want    []map[string]any // nil means an error
	}{
		"one":              {"a: 1", []map[string]any{{"a": int64(1)}}},
		"big integer":      {"a: 9007199254740993", []map[string]any{{"a": int64(9007199254740993)}}},
		"JSON":             {"{\n  \"a\": \"---\"\n}", []map[string]any{{"a": "---"}}},
		"several":          {"---\na: x\n--- # next\nb: z\n---\n", []map[string]any{{"a": "x"}, {"b": "z"}}},
		"empty documents":  {"# comment\n---\n\n---\na: x\n---\n# end", []map[string]any{{"a": "x"}}},
		"separator inside": {"a: |\n  x\n  ---\n  y\n", []map[string]any{{"a": "x\n---\ny\n"}}},
		"nothing":          {"# comment", []map[string]any{}},
		"list":             {"[a]", nil},
		"text":             {"a", nil},
		"duplicate key":    {"a: 1\na: 2", nil},
		"syntax":           {"a: [", nil},
		"second is broken": {"a: 1\n---\na: [", nil},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "f.yaml")
			if err := os.WriteFile(path, []byte(tt.content), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := ReadFile(path)
			if (err != nil) != (tt.want == nil) || len(got) != len(tt.want) ||
				len(got) > 0 && !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %v, %v, want %v", got, err, tt.want)
			}
		})
	}
	if _, err := ReadFile(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Error("a missing file was accepted")
	}
}
