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
	"strings"
	"syscall"
	"testing"
	"testing/fstest"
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
		"end marker":       {"a: 1\n...\n---\nb: 2\n...\n# end\n", []map[string]any{{"a": int64(1)}, {"b": int64(2)}}},
		// Nothing may be dropped silently.
		"after an end marker":      {"a: 1\n...\nb: 2\n", nil},
		"empty before end marker":  {"# nothing\n--- \n~\n...\nb: 2\n", nil},
		"JSON objects":             {"{\"a\": 1}\n{\"b\": 2}\n", nil},
		"JSON objects on a line":   {`{"a": 1}{"b": 2}`, nil},
		"JSON objects, separated":  {"{\"a\": 1}\n---\n{\"b\": 2}\n", []map[string]any{{"a": int64(1)}, {"b": int64(2)}}},
		"text after JSON":          {"{\"a\": 1}\nb", nil},
		"separator after return":   {"a: 1\r---\rb: 2\r", nil},
		"document on a separator":  {"a: 1\n--- {b: 2}\n", nil},
		"broken after end marker":  {"a: 1\n...\nb: [", nil},
		"directive after document": {"a: 1\n...\n%YAML 1.1\n---\nb: 2\n", nil},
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

// TestLongLastLine checks lines that fill the reader's buffer at the end of a file.
func TestLongLastLine(t *testing.T) {
	for _, size := range []int{4095, 4096, 4097, 8192} {
		for _, end := range []string{"", "\n", "\r\n"} {
			line := func(before, after string) (string, string) {
				text := strings.Repeat("x", size-len(before)-len(after))
				return before + text + after, text
			}
			document, text := line(`{"b": "`, `"}`)
			value, valueText := line("b: ", "")
			for content, want := range map[string][]map[string]any{
				"a: 1\n---\n" + document + end: {{"a": int64(1)}, {"b": text}},
				document + end:                 {{"b": text}},
				"a: 1\n" + value + end:         {{"a": int64(1), "b": valueText}},
			} {
				got, err := ReadFS(fstest.MapFS{"f": {Data: []byte(content)}}, "f")
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Errorf("%d bytes and %q: got %d documents, %v", size, end, len(got), err)
				}
			}
		}
	}
	// What is there already doesn't change.
	got, err := ReadFS(fstest.MapFS{"f": {Data: []byte("a: |+\n  x\n\n")}}, "f")
	if err != nil || !reflect.DeepEqual(got, []map[string]any{{"a": "x\n\n"}}) {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestErrorsDoNotQuoteSeparators(t *testing.T) {
	_, err := ReadFS(fstest.MapFS{"f": {Data: []byte("a: 1\n--- {password: hunter2}\n")}}, "f")
	if want := "document 1: a line that starts with --- can hold only a comment after it"; err == nil || err.Error() != want {
		t.Errorf("err = %v, want %s", err, want)
	}
}

func TestReadFileLimits(t *testing.T) {
	dir := t.TempDir()
	pipe := filepath.Join(dir, "pipe.yaml")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	device := filepath.Join(dir, "zero.yaml")
	if err := os.Symlink("/dev/zero", device); err != nil {
		t.Fatal(err)
	}
	huge := filepath.Join(dir, "huge.yaml")
	if err := os.WriteFile(huge, []byte("a: 1\n#"+strings.Repeat("x", MaxFileBytes)), 0o600); err != nil {
		t.Fatal(err)
	}
	const irregular = "not a regular file"
	for path, want := range map[string]string{
		pipe: irregular, device: irregular, dir: irregular, huge: "over the limit of 8 MiB",
	} {
		if _, err := ReadFile(path); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", path, err, want)
		}
	}
}

func TestLooksLikeManifest(t *testing.T) {
	const manifest = "# x\napiVersion: v1\nkind: Pod\n"
	for name, tt := range map[string]struct {
		content string
		want    bool
	}{
		"x.yaml.txt":    {"", true},
		"x.YML~":        {"", true},
		"x.json.bak":    {"", true},
		"x.txt":         {manifest, true},
		"x":             {`{"apiVersion": "v1", "kind": "Pod"}`, true},
		"mark.txt":      {"\ufeffapiVersion: v1\nkind: Pod\n", true},
		"indented.txt":  {"  apiVersion: v1\n  kind: Pod\n", true},
		"README.md":     {manifest, false},
		"notes.txt":     {"The apiVersion: and the kind: matter.", false},
		"x.jsonnet":     {"{}", false},
		"about-yaml.py": {"", false},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(tt.content), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := LooksLikeManifest(os.DirFS(dir), name); got != tt.want {
			t.Errorf("%s = %v", name, got)
		}
	}
	for name, want := range map[string]bool{"x.yaml": true, "x.YAML": true, "x.Yml": true, "x.json": true, "x.txt": false} {
		if IsFile(name) != want {
			t.Errorf("IsFile(%s) = %v", name, !want)
		}
	}
}
