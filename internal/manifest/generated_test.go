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
	"fmt"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
)

// forms are documents with a number and a text. Every line ends with \n, except the
// last one.
var forms = []func(id int, text string) string{
	func(id int, text string) string { return fmt.Sprintf("id: %d\ntext: %s", id, text) },
	func(id int, text string) string { return fmt.Sprintf("text: %s\nid: %d", text, id) },
	func(id int, text string) string { return fmt.Sprintf("{id: %d, text: %s}", id, text) },
	func(id int, text string) string { return fmt.Sprintf(`{"id": %d, "text": "%s"}`, id, text) },
	func(id int, text string) string {
		return fmt.Sprintf("{\n  \"id\": %d,\n  \"text\":\n\"%s\"\n}", id, text)
	},
	func(id int, text string) string { return fmt.Sprintf("# %s\nid: %d\ntext: '%s' # end", text, id, text) },
	func(id int, text string) string { return fmt.Sprintf("id: %d\n\ntext: \"%s\"\n# %s", id, text, text) },
}

// separators says for what is between two documents whether it has to be accepted.
// The others may be an error.
var separators = map[string]bool{
	"\n---\n": true, "\n--- \n": true, "\n---\t# next\n": true, "\n---\n---\n": true, "\n---\n# nothing\n---\n\n": true,
	"\n...\n---\n": true,
	"\n...\n":      false, "\n": false, "": false, " ": false, "\n--- ": false, "\n ---\n": false, "\n---#\n": false,
	"\n----\n": false, "\n...\n...\n": false, "\n\ufeff---\n": false, "\n---\n%YAML 1.1\n---\n": false, "\n\x00\n": false,
	"\u2028---\u2028": false, "\n---\n~\n...\n": false,
}

// TestNothingIsSkipped checks that every document in a file is returned complete, or
// that the file is an error, whatever the reason to skip something could be.
func TestNothingIsSkipped(t *testing.T) {
	seed := rand.Uint64()
	random := rand.New(rand.NewPCG(seed, 0))
	var good, bad []string
	for separator, accepted := range separators {
		if accepted {
			good = append(good, separator)
		} else {
			bad = append(bad, separator)
		}
	}
	accepted := 0
	for i := range 4000 {
		var content strings.Builder
		want := make([]map[string]any, 1+random.IntN(4))
		valid := true
		for id := range want {
			if id > 0 {
				separator := good[random.IntN(len(good))]
				if random.IntN(8) == 0 {
					separator, valid = bad[random.IntN(len(bad))], false
				}
				sofar := content.String()
				if !strings.Contains(separator, "\n") && strings.Contains(sofar[strings.LastIndex(sofar, "\n")+1:], "#") {
					separator = "\n" // or the document would be part of a comment
				}
				content.WriteString(separator)
			}
			form := forms[random.IntN(len(forms))]
			// Sizes around those of buffers are where something could go wrong.
			size := 1 + random.IntN(100)
			if random.IntN(3) == 0 {
				document := form(id, "")
				size = 4096*(1+random.IntN(4)) - (len(document) - strings.LastIndex(document, "\n") - 1) + random.IntN(5) - 2
			}
			text := strings.Repeat("x", size)
			content.WriteString(form(id, text))
			want[id] = map[string]any{"id": int64(id), "text": text}
		}
		end := []string{"", "", "\n", "\n\n", "\n---", "\n---\n", "\n...", "\n# end", " "}[random.IntN(9)]
		content.WriteString(end)
		file := content.String()
		switch random.IntN(6) {
		case 0, 1:
			file = strings.ReplaceAll(file, "\n", "\r\n")
		case 2:
			file, valid = strings.ReplaceAll(file, "\n", "\r"), false
		case 3:
			file = "\ufeff" + file
			valid = false
		}
		got, err := ReadFS(fstest.MapFS{"f": {Data: []byte(file)}}, "f")
		if err != nil {
			if valid {
				t.Fatalf("seed %d, file %d: %v in %s", seed, i, err, shorten(file))
			}
			continue
		}
		accepted++
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("seed %d, file %d: got %s, want %s from %s", seed, i,
				shorten(fmt.Sprint(got)), shorten(fmt.Sprint(want)), shorten(file))
		}
	}
	if accepted < 1000 {
		t.Errorf("only %d files were accepted", accepted)
	}
}

// shorten makes long runs of x readable.
func shorten(text string) string {
	for _, run := range strings.FieldsFunc(text, func(c rune) bool { return c != 'x' }) {
		if len(run) > 100 {
			text = strings.Replace(text, run, fmt.Sprintf("<%d x>", len(run)), 1)
		}
	}
	return fmt.Sprintf("%q", text)
}
