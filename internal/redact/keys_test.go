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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// generatedKeys returns new private keys in PEM format, without a final line break.
func generatedKeys(t testing.TB) map[string]string {
	t.Helper()
	keys := map[string]string{}
	add := func(name, kind string, der []byte, err error) {
		if err != nil {
			t.Fatal(err)
		}
		keys[name] = strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: kind + "PRIVATE KEY", Bytes: der})))
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	add("RSA", "RSA ", x509.MarshalPKCS1PrivateKey(rsaKey), nil)
	der, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	add("RSA in PKCS #8", "", der, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err = x509.MarshalECPrivateKey(ecKey)
	add("EC", "EC ", der, err)
	der, err = x509.MarshalPKCS8PrivateKey(ecKey)
	add("EC in PKCS #8", "", der, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err = x509.MarshalPKCS8PrivateKey(edKey)
	add("Ed25519", "", der, err)
	return keys
}

// eachLine formats every line of a key and puts them together.
func eachLine(key, format, separator string) string {
	var lines []string
	for line := range strings.SplitSeq(key, "\n") {
		lines = append(lines, fmt.Sprintf(format, line))
	}
	return strings.Join(lines, separator)
}

func inBase64(text string) string { return base64.StdEncoding.EncodeToString([]byte(text)) }

// layouts are the ways in which people put a key into a file or a script.
var layouts = map[string]func(key string) string{
	"plain":         func(key string) string { return key + "\n" },
	"CRLF":          func(key string) string { return eachLine(key, "%s", "\r\n") },
	"indented":      func(key string) string { return eachLine(key, "      %s", "\n") },
	"without END":   func(key string) string { return key[:strings.LastIndex(key, "\n-----END")] },
	"escaped once":  func(key string) string { return `"` + eachLine(key, "%s", `\n`) + `\n"` },
	"escaped twice": func(key string) string { return `"{\"k\": \"` + eachLine(key, "%s", `\\n`) + `\\n\"}"` },
	"escaped slashes": func(key string) string {
		return `{"k": "` + strings.ReplaceAll(eachLine(key, "%s", `\n`), "/", `\/`) + `"}`
	},
	"on one line":            func(key string) string { return eachLine(key, "%s", " ") },
	"concatenated":           func(key string) string { return eachLine(key, `"%s\n"`, " +\n  ") },
	"concatenated, compact":  func(key string) string { return eachLine(key, `'%s\n'`, "+") },
	"JSON list":              func(key string) string { return "[" + eachLine(key, `"%s"`, ", ") + "]" },
	"JSON list, on lines":    func(key string) string { return "[\n" + eachLine(key, `  "%s"`, ",\n") + "\n]" },
	"YAML list":              func(key string) string { return eachLine(key, "- %s", "\n") },
	"echo":                   func(key string) string { return eachLine(key, "echo %s >> file", "\n") },
	"echo with quotes":       func(key string) string { return eachLine(key, "echo '%s' >> /etc/ssl/tls.key", "\n") },
	"# comment":              func(key string) string { return eachLine(key, "# %s", "\n") },
	"// comment":             func(key string) string { return eachLine(key, "// %s", "\n") },
	"// comment, compact":    func(key string) string { return eachLine(key, "//%s", "\n") },
	"> quote":                func(key string) string { return eachLine(key, "> %s", "\n") },
	"diff":                   func(key string) string { return eachLine(key, "+%s", "\n") },
	"diff, indented":         func(key string) string { return eachLine(key, "+  %s", "\n") },
	"| margin":               func(key string) string { return eachLine(key, "  | %s", "\n") },
	"base64":                 func(key string) string { return inBase64(key + "\n") },
	"base64 moved by one":    func(key string) string { return inBase64("\n" + key) },
	"base64 moved by two":    func(key string) string { return inBase64("\n\n" + key + "\n") },
	"wrapped base64":         func(key string) string { return wrap(inBase64(key)) },
	"wrapped, moved by one":  func(key string) string { return wrap(inBase64("\n" + key)) },
	"wrapped, moved by two":  func(key string) string { return wrap(inBase64("#!" + key + "\n")) },
	"wrapped inside":         func(key string) string { return wrap(inBase64(strings.Repeat("echo 1\n", 9) + key)) },
	"wrapped and indented":   func(key string) string { return strings.ReplaceAll(wrap(inBase64(key)), "\n", "\n    ") },
	"base64 of indented key": func(key string) string { return inBase64("k: |\n" + eachLine(key, "  %s", "\n") + "\n") },
}

// keyParts returns what must not be left of a key in a layout: every line of it, as
// it is and in base64.
func keyParts(key, text string) []string {
	var parts []string
	for line := range strings.SplitSeq(key, "\n") {
		if !strings.HasPrefix(line, "-----") {
			parts = append(parts, line, strings.ReplaceAll(line, "/", `\/`))
		}
	}
	if !strings.Contains(text, "PRIVATE KEY") {
		// All of the base64 text belongs to the key, except for what precedes it.
		for line := range strings.FieldsSeq(text) {
			if len(line) >= 40 {
				for at := 0; at+40 <= len(line); at += 40 {
					parts = append(parts, line[at:at+40])
				}
			}
		}
	}
	return parts
}

// TestGeneratedKeys checks that nothing is left of real keys, whatever the layout.
func TestGeneratedKeys(t *testing.T) {
	rounds := 1
	if n, err := strconv.Atoi(os.Getenv("REDACT_KEY_ROUNDS")); err == nil {
		rounds = n
	}
	for range rounds {
		for kind, key := range generatedKeys(t) {
			for layout, format := range layouts {
				text := format(key)
				const before, after = "region: eu-west-1\n", "\n" + publicField + ": true\nzone: eu-west-1b\n"
				for wrapping, wrapper := range map[string]func(string) any{
					"in text": func(s string) any { return before + s + after },
					"in embedded YAML": func(s string) any {
						return before + "script: |\n  " + strings.ReplaceAll(s, "\n", "\n  ") + after
					},
					"in embedded JSON": func(s string) any {
						encoded, _ := json.Marshal(map[string]any{regionField: visible, "x": s, "zone": "eu-west-1b " + publicField})
						return string(encoded)
					},
				} {
					obj := map[string]any{regionField: "x", textField: wrapper(text)}
					redacted(t, obj, nil)
					got := obj[textField].(string)
					for _, part := range keyParts(key, text) {
						if layout == "wrapped inside" && strings.HasPrefix(text, part) {
							continue // what precedes the key
						}
						if strings.Contains(got, part) {
							t.Fatalf("%s, %s, %s: %q is left in\n%s", kind, layout, wrapping, part, got)
						}
					}
					for _, content := range []string{regionField, visible, "zone", "eu-west-1b", publicField} {
						if !strings.Contains(got, content) {
							t.Fatalf("%s, %s, %s: %q is hidden in\n%s", kind, layout, wrapping, content, got)
						}
					}
				}
			}
		}
	}
}

func TestKeyInAListOfLines(t *testing.T) {
	for kind, key := range generatedKeys(t) {
		list := []any{"eu-west-1", 1}
		for line := range strings.SplitSeq(key, "\n") {
			list = append(list, line)
		}
		obj := map[string]any{"args": append(list, "frankfurt", "public")}
		redacted(t, obj, nil)
		got := fmt.Sprint(obj)
		for _, part := range keyParts(key, key) {
			if strings.Contains(got, part) {
				t.Errorf("%s: %q is left in %s", kind, part, got)
			}
		}
		if !strings.Contains(got, "[eu-west-1 1 <redacted>") || !strings.Contains(got, "<redacted> <redacted> frankfurt public]") {
			t.Errorf("%s: got %s", kind, got)
		}
	}
}

// TestBase64KeyInAListOfLines splits a key in base64 over the items of a list.
func TestBase64KeyInAListOfLines(t *testing.T) {
	for kind, key := range generatedKeys(t) {
		text := wrap(inBase64(key + "\n"))
		list := []any{visible, 1}
		for line := range strings.SplitSeq(text, "\n") {
			list = append(list, line)
		}
		obj := map[string]any{"lines": append(list, "*", "frankfurt", "public")}
		redacted(t, obj, nil)
		got := fmt.Sprint(obj)
		want := "map[lines:[eu-west-1 1" + strings.Repeat(" "+Marker, strings.Count(text, "\n")+1) + " * frankfurt public]]"
		if got != want {
			t.Errorf("%s: got %s, want %s", kind, got, want)
		}
	}
}

// punctuation is what a rule may be about although it holds no letter or digit.
var punctuation = []string{"*", "/", "**", "/*", "*,*", "* * * * *", "-", "+", "#", "[]", "|", ">", "()", `\/`}

// TestKeysDoNotHidePunctuation puts it between the lines of keys, where it could
// pass for what separates them.
func TestKeysDoNotHidePunctuation(t *testing.T) {
	for kind, key := range generatedKeys(t) {
		header, body, _ := strings.Cut(key, "\n")
		body, _, _ = strings.Cut(body, "\n")
		encoded := strings.Split(wrap(inBase64(key)), "\n")
		for name, lines := range map[string][3]string{
			"lines of a key":   {header, body, body},
			"header":           {header, body, ""},
			"lines in base64":  {encoded[0], encoded[1], encoded[0]},
			"header in base64": {inBase64(header + "\n" + body), body, body},
		} {
			for _, between := range punctuation {
				list := []any{lines[0], between, lines[1], between, lines[2]}
				quoted := jsonText(between)
				inJSON := fmt.Sprintf(`{"verbs": ["%s", %s, "%s", %s, "%s"]}`, lines[0], quoted, lines[1], quoted, lines[2])
				inYAML := fmt.Sprintf("verbs:\n- \"%s\"\n- %s\n- \"%s\"\n- %s\n- \"%s\"\n", lines[0], quoted, lines[1], quoted, lines[2])
				inText := strings.Join([]string{lines[0], between, lines[1], between, lines[2]}, "\n")
				obj := map[string]any{"list": list, jsonField: inJSON, "yaml": inYAML, docField: inText}
				redacted(t, obj, nil)
				if list[1] != between || list[3] != between {
					t.Errorf("%s, %s, list: %q is hidden in %q", kind, name, between, list)
				}
				for _, field := range []string{jsonField, "yaml"} {
					var got struct{ Verbs []string }
					if err := yaml.Unmarshal([]byte(obj[field].(string)), &got); err != nil {
						t.Fatal(err)
					}
					if len(got.Verbs) != 5 || got.Verbs[1] != between || got.Verbs[3] != between {
						t.Errorf("%s, %s, %s: %q is hidden in\n%s", kind, name, field, between, obj[field])
					}
				}
				if got := obj[docField].(string); strings.Count(got, "\n"+between+"\n") != 2 {
					t.Errorf("%s, %s, text: %q is hidden in\n%s", kind, name, between, got)
				}
			}
		}
		// In base64 as a whole, what stands between the lines isn't hidden either.
		obj := map[string]any{docField: inBase64(header + "\n*\n" + body + "\n*\n" + body)}
		redacted(t, obj, nil)
		if got := obj[docField].(string); strings.Count(got, Marker) != 3 {
			t.Errorf("%s, encoded: got %s", kind, got)
		}
	}
}

// TestKeyInListHidesNoItem checks that items are never joined, not even over ones
// that hold only white space or quotes.
func TestKeyInListHidesNoItem(t *testing.T) {
	for _, between := range []string{" ", `"`, "''", "\n", `\n`} {
		first, _, _ := strings.Cut(keyLines, "\n")
		list := []any{keyBegin, between, first, between, first}
		redacted(t, map[string]any{"verbs": list}, nil)
		if want := []any{Marker, between, Marker, between, Marker}; !slices.Equal(list, want) {
			t.Errorf("got %q, want %q", list, want)
		}
	}
}

// craftedKey returns the lines of an RSA key whose numbers fit together and whose last
// line is the word: QInv can be anything if P is chosen to match.
func craftedKey(t *testing.T, word string) []any {
	t.Helper()
	ending, err := base64.StdEncoding.DecodeString(strings.Repeat("A", (4-len(word)%4)%4) + word)
	if err != nil {
		t.Fatal(err)
	}
	for size := 60; size < 200; size++ {
		inverse := make([]byte, size, size+len(ending))
		if _, err := rand.Read(inverse); err != nil {
			t.Fatal(err)
		}
		inverse[0] = 1
		qInv, q := new(big.Int).SetBytes(append(inverse, ending...)), big.NewInt(3)
		p := new(big.Int).Mul(qInv, q)
		p.Sub(p, big.NewInt(1))
		one := big.NewInt(1)
		der, err := asn1.Marshal(struct {
			Version                     int
			N, E, D, P, Q, DP, DQ, QInv *big.Int
		}{0, new(big.Int).Mul(p, q), one, one, p, q, one, one, qInv})
		if err != nil {
			t.Fatal(err)
		}
		body, ok := strings.CutSuffix(base64.StdEncoding.EncodeToString(der), word)
		if !ok {
			continue
		}
		for width := 60; width < 100; width++ {
			if len(body)%width == 0 {
				lines := []any{keyBegin}
				for line := range slices.Chunk([]byte(body), width) {
					lines = append(lines, string(line))
				}
				return append(lines, word)
			}
		}
	}
	t.Fatal("no key found")
	return nil
}

func TestCraftedKeysHideNoWord(t *testing.T) {
	for _, word := range []string{"secrets", "privileged", "escalate", "true", "get", publicField} {
		list := append(craftedKey(t, word), "pods")
		var text string
		for _, line := range list {
			text += line.(string) + "\n"
		}
		obj := map[string]any{"resources": list, textField: text, "json": jsonText(text)}
		redacted(t, obj, nil)
		if list[1] != Marker || list[len(list)-2] != word {
			t.Errorf("%s: got %v", word, list)
		}
		for _, field := range []string{"text", "json"} {
			if got := obj[field].(string); !strings.Contains(got, Marker) || !strings.Contains(got, word) {
				t.Errorf("%s: got %s", word, got)
			}
		}
	}
}

// TestKeysHideNothingElse puts parts of keys around content that a rule may be
// about. All of it has to stay visible.
func TestKeysHideNothingElse(t *testing.T) {
	content := []string{
		"eu-west-1", "frankfurt", "Frankfurt", "euCentral1", "UsEast1", "NorthVirginia", "publicRead", "t3xlarge", "m5.24xlarge",
		"0.0.0.0/0", "10.0.0.0/8", "::/0", "true", "PUBLIC", "443", "AKS", "https://evil.example.org:8443/Path/To9/Thing",
		"registry.example.com/Team/Image9:latest", "sha256:" + strings.Repeat("0123456789abcdef", 4),
		"arn:aws:iam::123456789012:role/PublicAdmin9", "0.0.0.0/1", "internet-facing", "S3FullAccess",
		// Base64 that isn't a key, because it holds text.
		inBase64("#!/bin/sh\naws s3 mb s3://bucket --region eu-west-1 # Europe\n"),
		// For these, see also TestKeysDoNotHidePunctuation.
		"*", "/", "**", "/*", "* * * * *",
	}
	for kind, key := range generatedKeys(t) {
		lines := strings.Split(key, "\n")
		header, footer, first := lines[0], lines[len(lines)-1], lines[1]
		fragments := map[string][2]string{
			"header":               {header, ""},
			"header and footer":    {header, footer},
			"footer":               {footer, ""},
			"footer above":         {footer, header},
			"line of a key":        {header + "\n" + first, footer},
			"short piece of a key": {header + "\n" + first[:20], footer},
			"whole key":            {key, ""},
			"key without END":      {strings.TrimSuffix(key, "\n"+footer), footer},
			"two headers":          {header + "\n" + header, footer + "\n" + footer},
			"PEM header":           {header + "\nProc-Type: 4,ENCRYPTED", footer},
			"header in base64":     {inBase64(header), inBase64(footer)},
			"key in base64":        {inBase64(key), ""},
		}
		for name, fragment := range fragments {
			for _, visible := range content {
				for layout, format := range map[string]string{
					"lines": "%s\n%s\n%s", "spaces": "%s %s %s", "comments": "# %s\nx: %s\n# %s", "items": "- %s\n- %s\n- %s",
					"value": "a:\n  # %s\n  %s\n  # %s", "JSON": `["%s", "%s", "%s"]`, "escaped": `%s\n%s\n%s`,
				} {
					above, below := fragment[0], fragment[1]
					switch layout {
					case "spaces":
						above, below = strings.ReplaceAll(above, "\n", " "), strings.ReplaceAll(below, "\n", " ")
					case "comments", "value":
						above, below = strings.ReplaceAll(above, "\n", "\n # "), strings.ReplaceAll(below, "\n", "\n # ")
					case "items":
						above, below = strings.ReplaceAll(above, "\n", "\n- "), strings.ReplaceAll(below, "\n", "\n- ")
					case "JSON":
						above, below = strings.ReplaceAll(above, "\n", `", "`), strings.ReplaceAll(below, "\n", `", "`)
					case "escaped":
						above, below = strings.ReplaceAll(above, "\n", `\n`), strings.ReplaceAll(below, "\n", `\n`)
					}
					obj := map[string]any{"text": fmt.Sprintf(format, above, visible, below)}
					redacted(t, obj, nil)
					if got := obj[textField].(string); !strings.Contains(got, visible) {
						t.Errorf("%s, %s, %s: %q is hidden in\n%s", kind, name, layout, visible, got)
					}
				}
			}
		}
	}
}
