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

package judge

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	utiljson "k8s.io/apimachinery/pkg/util/json"
	"sigs.k8s.io/yaml"
)

// TestRender checks that the text is the one sigs.k8s.io/yaml writes, and that the
// limit is exact.
func TestRender(t *testing.T) {
	deep := `{a: b}`
	for range 10 {
		deep = `{x: ` + deep + `, y: [` + deep + `]}`
	}
	manifests := []string{ //nolint:prealloc // three and the files
		`{a: "1", b: 1, c: 1.5, d: 1e+30, e: true, f: "true", g: null, h: "", i: "x\ny\n", j: [], k: {}, l: "é\u2028", m: 12345678901, n: "a: b", o: 1.0}`,
		`{10: a, 9: b, a10: c, a9: d, "": e, long: "` + strings.Repeat("word ", 100) + `"}`, deep,
	}
	files, err := filepath.Glob("../../research/2026-12-admission/manifests/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no manifests: %v", err)
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		manifests = append(manifests, string(data))
	}
	for _, manifest := range manifests {
		data, err := yaml.YAMLToJSON([]byte(manifest))
		if err != nil {
			t.Fatal(err)
		}
		var object map[string]any
		if err := utiljson.Unmarshal(data, &object); err != nil {
			t.Fatal(err)
		}
		out, err := yaml.Marshal(object)
		if err != nil {
			t.Fatal(err)
		}
		want := strings.TrimSuffix(string(out), "\n")
		if got, err := render(object, len(want)); err != nil || got != want {
			t.Errorf("got %v\n%s\nwant\n%s", err, got, want)
		}
		if _, err := render(object, len(want)-1); !errors.Is(err, errTooBig) {
			t.Errorf("err = %v for %d bytes above the limit", err, 1)
		}
	}
}
