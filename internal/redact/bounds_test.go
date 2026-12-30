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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"runtime"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/yaml"
)

const (
	planted = "hunter2-hunter2" // has to be redacted
	visible = "eu-west-1"       // has to stay

	docField      = "doc"
	regionField   = "region"
	passwordField = "password"
	publicField   = "publicRead"
	textField     = "text"
	jsonField     = "json"
)

// jsonText is a string in quotes.
func jsonText(s string) string {
	encoded, _ := json.Marshal(s)
	return string(encoded)
}

func indent(s, by string) string { return by + strings.ReplaceAll(s, "\n", "\n"+by) }

// several is the level of a wrapper that makes several documents of one. Only a
// string can hold them.
const several = -1

// wrappers put a YAML or JSON document into another one. The ones that put it into
// a string count as a level.
var wrappers = []struct {
	level int
	wrap  func(doc string, n int) string
}{
	{0, func(doc string, n int) string { // nested maps with a secret at every depth
		for range n {
			doc = "password: " + planted + "\na:\n" + indent(doc, " ")
		}
		return doc
	}},
	{0, func(doc string, n int) string {
		return "- " + strings.Repeat("[", n%8) + "x" + strings.Repeat("]", n%8) + "\n- \n" + indent(doc, "  ")
	}},
	{several, func(doc string, n int) string { return strings.Repeat("a: 1\n---\n", n) + doc }},
	{several, func(doc string, n int) string { return strings.Repeat("a: 1\n...\n", n) + doc }},
	{several, func(doc string, n int) string { return strings.Repeat("{\"a\": \"\\ud83d\\ude00\"}\n", n) + doc }},
	{0, func(doc string, n int) string {
		return "x: &x\n" + indent(doc, "  ") + "\ny: [" + strings.Repeat("*x, ", n) + "*x]"
	}},
	{0, func(doc string, n int) string {
		return "a: " + strings.Repeat("{b: [", n) + strings.Repeat("]}", n) + "\nc:\n" + indent(doc, "  ")
	}},
	{0, func(doc string, n int) string {
		return "a: [" + strings.Repeat("1,", 10*n) + "1]\nb:\n" + indent(doc, "  ")
	}},
	{1, func(doc string, _ int) string { return "{" + `"a": ` + jsonText(doc) + "}" }},
	{1, func(doc string, _ int) string { return `[{"password": "` + planted + `", "a": ` + jsonText(doc) + "}]" }},
	{1, func(doc string, _ int) string { return "a: |-\n" + indent(doc, "  ") }},
	{1, func(doc string, _ int) string {
		if strings.Contains(doc, "\n") { // indentation is lost in single quotes
			return doc
		}
		return "a: '" + strings.ReplaceAll(doc, "'", "''") + "'"
	}},
	{1, func(doc string, _ int) string {
		return "a: !!str &b # comment\n  \"\\\n  " + jsonText(doc)[1:] + "\nc: *b"
	}},
}

// noise is what has been slow, or could be, when it is repeated.
var noise = []string{
	"-----BEGIN PRIVATE KEY-----a: ", "-----BEGIN PRIVATE KEY-----\n", "-----BEGIN PRIVATE KEY-----aB1 ",
	"-----BEGIN PRIVATE KEY-----" + strings.Repeat("aB1+", 16) + " ", "-----END PRIVATE KEY-----",
	encodedBegin[0] + "aB1", encodedBegin[1] + " ", encodedBegin[2] + "\n", "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0t\n",
	"https://a:", "https://a:b/", "a:b@", "password", "password=", "password: '", `password="`, "--password ", "password: {",
	"token: *a\n", "a: &a x\n", "\\", "\\\\n", "\n---", "\n---\na: b", "'", `"`, "{", "[", "{a: [", "- ", "? ", "#\n", "a: b\n",
	"- a: b\n", "a: \"\\n\"\n", "a, ", "\t", "\u2028", "é", "eyJabcde.", "sk-", "aB1", "aB1 ", "basic ", "key: 1\n", "<<: *a\n", "!!str ",
	"\n...\n", "\n...\na: b", "{\"a\": 1}\n", "[1]", "\\ud83d\\ude00", "{\"a\": \"\\ud83d\\ude00\"} ", "https://a:b@", "@",
	"- --token\n- \"*\"\n", "args: [--token, a]\n---\n",
}

// generate builds a manifest from decisions, which a fuzzer or a random source
// makes. levels is how many strings the planted secret is in.
func generate(next func(n int) int, size int) (obj map[string]any, levels int) {
	doc := "password: " + planted + "\nregion: " + visible
	if next(2) == 0 {
		doc = `{"token": "` + planted + `", "region": "` + visible + `"}`
	}
	levels = 1
	inString := false // the next wrapper has to put the documents into a string
	for range next(7) {
		w := wrappers[next(len(wrappers))]
		if inString && w.level != 1 {
			continue
		}
		repeat := 1 + next(4)
		if next(3) == 0 {
			repeat = 1 + next(300)
		}
		if wrapped := w.wrap(doc, repeat); len(wrapped) <= size && wrapped != doc {
			doc, levels, inString = wrapped, levels+max(w.level, 0), w.level == several
		}
	}
	obj = map[string]any{docField: doc}
	if next(2) == 0 {
		text := noise[next(len(noise))]
		if next(3) == 0 {
			text += noise[next(len(noise))]
		}
		if room := size - len(doc); room > 0 {
			obj["noise"] = strings.Repeat(text, next(room/len(text)+1))
		}
	}
	for range next(4) * next(40) {
		obj = map[string]any{"a": obj, passwordField: planted}
	}
	return obj, levels
}

// check redacts obj and reports what breaks a guarantee.
func check(obj map[string]any, levels int) error {
	before, err := json.Marshal(obj)
	if err != nil {
		return err
	}
	started := time.Now()
	_, err = Manifest(context.Background(), obj, nil, nil, testLimit)
	// Far more than it takes, since tests run on busy machines.
	if took := time.Since(started); took > 5*time.Second {
		return fmt.Errorf("took %v", took)
	}
	if errors.Is(err, ErrTooMuchWork) && len(before) > testLimit/16 {
		return nil
	}
	if err != nil {
		return err
	}
	after, err := json.Marshal(obj)
	if err != nil {
		return err
	}
	text := string(after)
	if limit := len(before) + strings.Count(text, `\u003credacted\u003e`)*len(`\u003credacted\u003e`); len(text) > limit {
		return fmt.Errorf("%d bytes became %d", len(before), len(text))
	}
	if levels <= maxEmbedded && strings.Contains(text, planted) {
		return errors.New("the secret is still there")
	}
	if !strings.Contains(text, visible) {
		return errors.New("unrelated content is hidden")
	}
	return nil
}

// TestGenerated combines wrappers, depths and repetitions at random. The fuzz test
// does the same for as long as it is told to.
func TestGenerated(t *testing.T) {
	seed := rand.Uint64()
	random := rand.New(rand.NewPCG(seed, 0))
	for i := range 300 {
		size := 4 << 10
		if i%30 == 0 {
			size = testLimit
		}
		obj, levels := generate(random.IntN, size)
		text, _ := json.Marshal(obj)
		if err := check(obj, levels); err != nil {
			t.Fatalf("seed %d, manifest %d: %v: %.2000s", seed, i, err, text)
		}
	}
}

func FuzzGenerated(f *testing.F) {
	for seed := range byte(20) {
		f.Add([]byte{seed, 3 * seed, 5 * seed, 7 * seed, 11 * seed, 13 * seed, 17 * seed, 19 * seed, 23 * seed, 29 * seed})
	}
	f.Fuzz(func(t *testing.T, decisions []byte) {
		next := func(n int) int {
			if len(decisions) == 0 || n <= 1 {
				return 0
			}
			value := int(decisions[0])
			decisions = decisions[1:]
			if n > 256 && len(decisions) > 0 {
				value = value<<8 | int(decisions[0])
				decisions = decisions[1:]
				if n > 1<<16 {
					value *= 2
				}
			}
			return value % n
		}
		obj, levels := generate(next, testLimit)
		text, _ := json.Marshal(obj)
		if err := check(obj, levels); err != nil {
			t.Fatalf("%v: %.2000s", err, text)
		}
	})
}

// FuzzText puts any text into a manifest, next to a secret and in a document.
func FuzzText(f *testing.F) {
	for _, text := range noise {
		f.Add(text, uint16(3))
	}
	f.Add("a: \"x\\\n  \\ty\\u00e9\"\nb: 'it''s'\nc: >-\n  d\n  e\n\n  f\ng: h\n  i\n", uint16(1))
	f.Fuzz(func(t *testing.T, text string, repeat uint16) {
		if text = strings.ToValidUTF8(text, ""); text == "" {
			return
		}
		text = strings.Repeat(text, min(1+int(repeat), 1+(16<<10)/len(text)))
		if len(text) > testLimit/2 {
			return
		}
		for _, doc := range []string{
			text, "password: " + planted + "\nregion: " + visible + "\nx: " + jsonText(text), text + "\n---\npassword: " + planted,
		} {
			obj := map[string]any{docField: doc, regionField: visible}
			started := time.Now()
			_, err := Manifest(t.Context(), obj, nil, nil, testLimit)
			if took := time.Since(started); took > 5*time.Second {
				t.Fatalf("took %v", took)
			}
			if errors.Is(err, ErrTooMuchWork) && len(doc) > testLimit/16 {
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := obj[docField].(string); doc != text && strings.Contains(got, planted) && !strings.Contains(text, planted) {
				t.Fatalf("the secret is still there: %q", got)
			}
		}
	})
}

// worst returns manifests just below the limit that need the most work for their
// size, or did in earlier versions.
func worst() map[string]any {
	const size = testLimit - 1<<10
	manifests := map[string]any{}
	for _, text := range noise {
		manifests[fmt.Sprintf("%q", text)] = strings.Repeat(text, size/len(text))
	}
	manifests["fields"] = func() any {
		fields := map[string]any{}
		for i := range size / 14 {
			fields[fmt.Sprintf("key%d", i)] = "a"
		}
		return fields
	}()

	// Documents in strings in documents, below nested maps.
	doc := `{"password": "x", "a": [` + strings.Repeat("1,", 12_000) + `1]}`
	for range 3 {
		doc = `{"password": "x", "a": ` + jsonText(doc) + `}`
	}
	var nested any = map[string]any{passwordField: "x", "a": doc}
	for range 150 {
		nested = map[string]any{passwordField: "x", "a": nested}
	}
	manifests["nested documents"] = nested
	inner := doc
	for range 150 {
		inner = "password: x\na:\n" + indent(inner, " ")
	}
	manifests["nested documents in YAML"] = inner

	manifests["deep"] = strings.Repeat(`{"password": "x", "a": `, 5000) + "1" + strings.Repeat("}", 5000)
	manifests["aliases"] = "a: &a \"" + strings.Repeat("long text ", 1000) + "\"\npassword: x\nb: [" + strings.Repeat("*a, ", 25_000) + "]\n"
	manifests["nested aliases"] = "a: &a [" + strings.Repeat("x, ", 50) + "]\nb: &b [" + strings.Repeat("*a, ", 50) + "]\nc: &c [" +
		strings.Repeat("*b, ", 50) + "]\npassword: x\nd: [" + strings.Repeat("*c, ", 50) + "]\n"
	manifests["contains itself"] = "a: &a [*a]\npassword: x\n"
	manifests["merged"] = "a: &a {" + strings.Repeat("k: v, ", 5000) + "}\nb: [" + strings.Repeat("{<<: *a}, ", 9000) + "]"
	manifests["many keys named key"] = "credentials: {" + strings.Repeat("key: 1, ", 15_000) + "}"
	manifests["documents in a list"] = "- " + strings.Repeat(jsonText("a: 1\nb: 2")+"\n- ", 8000) + "x"
	manifests["base64"] = strings.Repeat("aB1+", size/4)
	manifests["wrapped base64"] = strings.Repeat(encodedBegin[0]+strings.Repeat("aB1+", 16)+"\n", size/77)
	manifests["short keys in base64"] = inBase64(strings.Repeat(keyBegin+"\n"+keyLines+"\n", size/4*3/170))
	return manifests
}

// TestWorkIsBounded redacts the worst manifests, with little memory. It checks the
// memory allocated, which doesn't depend on how fast the machine is.
func TestWorkIsBounded(t *testing.T) {
	for name, content := range worst() {
		t.Run(name, func(t *testing.T) {
			obj := map[string]any{docField: content}
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			started := time.Now()
			_, err := Manifest(t.Context(), obj, nil, nil, testLimit)
			took := time.Since(started)
			runtime.ReadMemStats(&after)
			allocated := (after.TotalAlloc - before.TotalAlloc) >> 20
			t.Logf("%s: %v, %d MiB allocated, %v", name, took.Round(time.Millisecond), allocated, err)
			if err != nil && !errors.Is(err, ErrTooMuchWork) {
				t.Error(err)
			}
			if allocated > 200 || took > 5*time.Second {
				t.Errorf("took %v and %d MiB", took, allocated)
			}
			if err == nil {
				if text, _ := yaml.Marshal(obj); strings.Contains(string(text), "password: x\n") {
					t.Error("a secret is still there")
				}
			}
		})
	}
}

// TestDeadlineIsRespected ends the context while a manifest is being redacted.
func TestDeadlineIsRespected(t *testing.T) {
	list := make([]any, 200)
	for i := range list {
		list[i] = strings.Repeat("password: x\n", 5000)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err := Manifest(ctx, map[string]any{"a": list}, nil, nil, 100<<20) // far above what the engine allows
	if took := time.Since(started); !errors.Is(err, context.DeadlineExceeded) || took > 2*time.Second {
		t.Errorf("err = %v after %v", err, took)
	}
}
