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

package redact

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// TestEscapedLineBreaks checks that a secret ends at a line break that is escaped,
// because the text is searched before it is parsed, and some of it never is.
func TestEscapedLineBreaks(t *testing.T) {
	const rest = "publicRead=true\nregion=eu\nmail=a@b"
	for name, tt := range map[string]struct{ in, want string }{
		"one value":        {"DB_PASSWORD=x1\n" + rest, "DB_PASSWORD=<redacted>\n" + rest},
		"empty value":      {"DB_PASSWORD=\nimage=nginx\n" + rest, "DB_PASSWORD=\nimage=nginx\n" + rest},
		"with a colon":     {"password: x1\npublicRead: true", "password: <redacted>\npublicRead: true"},
		"empty, colon":     {"password: \npublicRead: true", "password: \npublicRead: true"},
		"several":          {"TOKEN=x1\nregion=eu\nTOKEN=x2\n" + rest, "TOKEN=<redacted>\nregion=eu\nTOKEN=<redacted>\n" + rest},
		"flag":             {"run --password x1\n" + rest, "run --password <redacted>\n" + rest},
		"flag, no value":   {"run --password \n" + rest, "run --password \n" + rest},
		"URL":              {"url=https://u:x1\n" + rest, "url=https://u:x1\n" + rest},
		"password in URL":  {"a=b\nurl=https://u:x1@h\n" + rest, "a=b\nurl=https://u:<redacted>@h\n" + rest},
		"AWS key ID":       {"a\n" + fakeAWSKeyID + "\n" + rest, "a\n<redacted>\n" + rest},
		"AWS secret key":   {"a\n" + fakeAWSSecret + "\n" + rest, "a\n<redacted>\n" + rest},
		"39 characters":    {"a\n" + fakeAWSSecret[1:] + "\n" + rest, "a\n" + fakeAWSSecret[1:] + "\n" + rest},
		"39 after a tab":   {"a\t" + fakeAWSSecret[1:] + "\n" + rest, "a\t" + fakeAWSSecret[1:] + "\n" + rest},
		"after a tab":      {"a\t" + fakeAWSSecret + "\n" + rest, "a\t<redacted>\n" + rest},
		"escaped by code":  {"a&" + fakeAWSSecret[:35] + "\n" + rest, "a&" + fakeAWSSecret[:35] + "\n" + rest},
		"Windows line end": {"DB_PASSWORD=x1\r\n" + rest, "DB_PASSWORD=<redacted>\r\n" + rest},
	} {
		in, want := tt.in, tt.want
		// The marker has to stay as it is, not as \u003credacted\u003e.
		quote := func(s string) string {
			parts := strings.Split(s, Marker)
			for i, part := range parts {
				parts[i] = strings.Trim(jsonText(part), `"`)
			}
			return strings.Join(parts, Marker)
		}
		for level := range 6 { // deeper than strings are parsed
			for form, format := range map[string]string{
				"in JSON": `{"env": "%s"}`, "in YAML": `env: "%s"`, "in a script": `printf "%s"`, "in a list": `["%s"]`,
			} {
				if level == 0 {
					format = "# %s"
				}
				obj := map[string]any{"a": fmt.Sprintf(format, in)}
				redacted(t, obj, nil)
				if got := obj["a"]; got != fmt.Sprintf(format, want) {
					t.Errorf("%s, %s, escaped %d times:\ngot  %s\nwant %s", name, form, level, got, fmt.Sprintf(format, want))
				}
			}
			in, want = quote(in), quote(want)
		}
	}
	for _, br := range []string{`\u000a`, `\u000D`, `\\u000A`, `\\\r`} {
		obj := map[string]any{"a": `{"env": "DB_PASSWORD=x1` + br + `publicRead=true"}`}
		redacted(t, obj, nil)
		if want := `{"env": "DB_PASSWORD=<redacted>` + br + `publicRead=true"}`; obj["a"] != want {
			t.Errorf("got %s, want %s", obj["a"], want)
		}
	}
	// A value in quotes doesn't end there.
	obj := map[string]any{"a": `x password="a\nb c" --token "d\ne f" region=eu`}
	redacted(t, obj, nil)
	if want := `x password="<redacted>" --token "<redacted>" region=eu`; obj["a"] != want {
		t.Errorf("got %s, want %s", obj["a"], want)
	}
}

// TestFakeKeysInPolicies puts wildcards between a header and one line of a real key,
// where a policy has them.
func TestFakeKeysInPolicies(t *testing.T) {
	lines := strings.Split(generatedKeys(t)["Ed25519"], "\n")
	header, line := lines[0], lines[1]
	list := func(item string) []any { return []any{header, item, line} }
	policy, err := json.Marshal(map[string]any{"Statement": []any{map[string]any{
		"Effect": "Allow", "Action": list("*"), "Resource": list("*"),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	obj := map[string]any{
		"verbs": list("*"), "paths": list("/"), "policy": string(policy),
		"schedule": "a:\n  # " + header + "\n  * * * * *\n  # " + line + "\n",
	}
	redacted(t, obj, nil)
	hidden := func(item string) string { return fmt.Sprint([]any{Marker, item, Marker}) }
	if got := fmt.Sprint(obj["verbs"]); got != hidden("*") {
		t.Errorf("verbs = %s", got)
	}
	if got := fmt.Sprint(obj["paths"]); got != hidden("/") {
		t.Errorf("paths = %s", got)
	}
	if got := obj["policy"].(string); strings.Count(got, `["<redacted>","*","<redacted>"]`) != 2 {
		t.Errorf("policy = %s", got)
	}
	if got, want := obj["schedule"], "a:\n  # <redacted>\n  * * * * *\n  # <redacted>\n"; got != want {
		t.Errorf("schedule = %s", got)
	}
}
