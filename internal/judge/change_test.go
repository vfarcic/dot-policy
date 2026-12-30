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
	"encoding/json"
	"math/rand/v2"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/yaml"
)

func TestCompare(t *testing.T) {
	const deleting = `metadata: {deletionTimestamp: "2026-12-27T00:00:00Z", finalizers: [a, b]}`
	const deletingThree = `metadata: {deletionTimestamp: "2026-12-27T00:00:00Z", finalizers: [a, b, c]}`
	const spec = "spec: {a: 1}"
	tests := map[string]struct {
		before, after string
		noStatus      bool
		want          Change
	}{
		"same":                     {before: spec, after: spec, want: Unchanged},
		"spec":                     {before: spec, after: `spec: {a: 2}`, want: Changed},
		"removed":                  {before: spec, after: `{}`, want: Changed},
		"new field":                {before: spec, after: "spec: {a: 1}\ndata: {b: c}", want: Changed},
		"label":                    {before: `{}`, after: `metadata: {labels: {a: b}}`, want: Changed},
		"annotation":               {before: `metadata: {annotations: {a: b}}`, after: `metadata: {annotations: {a: c}}`, want: Changed},
		"empty labels":             {before: `{}`, after: `metadata: {labels: {}}`, want: Unchanged},
		"version and generation":   {before: `metadata: {resourceVersion: "1", generation: 1}`, after: `metadata: {resourceVersion: "2", generation: 2}`, want: Unchanged},
		"managed fields":           {before: `{}`, after: `metadata: {managedFields: [{manager: x}]}`, want: Unchanged},
		"owner":                    {before: `{}`, after: `metadata: {ownerReferences: [{name: x}]}`, want: Changed},
		"status":                   {before: `status: {a: 1}`, after: `status: {a: 2}`, want: Unchanged},
		"status that users write":  {before: `status: {a: 1}`, after: `status: {a: 2}`, noStatus: true, want: Changed},
		"finalizer removed":        {before: deleting, after: `metadata: {deletionTimestamp: "2026-12-27T00:00:00Z", finalizers: [b]}`, want: FinalizersRemoved},
		"all finalizers removed":   {before: deleting, after: `metadata: {deletionTimestamp: "2026-12-27T00:00:00Z"}`, want: FinalizersRemoved},
		"finalizer added":          {before: deleting, after: deletingThree, want: Changed},
		"finalizers reordered":     {before: deleting, after: `metadata: {deletionTimestamp: "2026-12-27T00:00:00Z", finalizers: [b, a]}`, want: Changed},
		"finalizer repeated":       {before: deletingThree, after: `metadata: {deletionTimestamp: "2026-12-27T00:00:00Z", finalizers: [a, a]}`, want: Changed},
		"removed and reordered":    {before: deletingThree, after: `metadata: {deletionTimestamp: "2026-12-27T00:00:00Z", finalizers: [c, a]}`, want: FinalizersRemoved},
		"field named finalizers":   {before: `finalizers: [a, b]`, after: `finalizers: [a]`, want: Changed},
		"finalizer and spec":       {before: deleting, after: "metadata: {deletionTimestamp: \"2026-12-27T00:00:00Z\"}\nspec: {a: 1}", want: Changed},
		"finalizer, not deleted":   {before: `metadata: {finalizers: [a]}`, after: `{}`, want: Changed},
		"deletion only in the new": {before: `metadata: {finalizers: [a]}`, after: `metadata: {deletionTimestamp: "2026-12-27T00:00:00Z"}`, want: Changed},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			read := func(source string) *Object {
				data, err := yaml.YAMLToJSON([]byte(source))
				if err != nil {
					t.Fatal(err)
				}
				return readObject(t, string(data), !tt.noStatus, 0)
			}
			before, after := read(tt.before), read(tt.after)
			if got := Compare(before, after); got != tt.want {
				t.Errorf("Compare = %v, want %v", got, tt.want)
			}
			if same := before.Hash() == after.Hash(); same != (tt.want == Unchanged) {
				t.Errorf("same hash: %v", same)
			}
		})
	}
}

// TestCompareManyFinalizers: users decide how many there are, and other requests wait for
// the memory meanwhile.
func TestCompareManyFinalizers(t *testing.T) {
	object := func(finalizers ...string) *Object {
		return readObject(t, `{"metadata":{"deletionTimestamp":"2026-01-01T00:00:00Z","finalizers":["`+strings.Join(finalizers, `","`)+`"]}}`, true, 1000)
	}
	many := make([]string, 100_000)
	for i := range many {
		many[i] = "example.com/" + strconv.Itoa(i)
	}
	few := many[:8000]
	repeated := slices.Concat(few, slices.Repeat(few[7999:], 180_000))
	for name, tt := range map[string]struct {
		before, after *Object
		want          Change
	}{
		"one of many is repeated": {object(few...), object(repeated...), Changed},
		"one is removed":          {object(few...), object(few[1:]...), FinalizersRemoved},
		"all are removed":         {object(many...), readObject(t, `{"metadata":{"deletionTimestamp":"x"}}`, true, 0), FinalizersRemoved},
		"too many to tell":        {object(many...), object(many[1:]...), Changed},
		"too many, the same":      {object(many...), object(many...), Unchanged},
	} {
		started := time.Now()
		if got := Compare(tt.before, tt.after); got != tt.want {
			t.Errorf("%s: %v, want %v", name, got, tt.want)
		}
		if took := time.Since(started); took > 100*time.Millisecond { // it took seconds
			t.Errorf("%s: it takes %s", name, took)
		}
		if n := len(tt.before.finalizers); n > maxFinalizers {
			t.Errorf("%s: %d are kept", name, n)
		}
	}
	if content := object("a", "b").Content; !reflect.DeepEqual(content["metadata"].(map[string]any)["finalizers"], []any{"a", "b"}) {
		t.Errorf("content = %v", content)
	}
}

func readObject(t *testing.T, source string, hasStatus bool, keep int) *Object {
	t.Helper()
	o, err := ReadObject(json.NewDecoder(strings.NewReader(source)), hasStatus, keep)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestReadObject(t *testing.T) {
	const manifest = `{"apiVersion": "v1", "kind": "X", "metadata": {"name": "x", "uid": "u", "managedFields": [{"a": {}}],
		"finalizers": ["f"], "labels": {"a": "b"}, "annotations": {"c": "d", "kubectl.kubernetes.io/last-applied-configuration": "{}"}},
		"spec": {"n": 1.50, "list": [[], {}, [1, "two", null, true, {"a": [{}]}]], "empty": ""}, "status": {"x": 1}}`
	var want map[string]any
	decoder := json.NewDecoder(strings.NewReader(manifest))
	decoder.UseNumber()
	if err := decoder.Decode(&want); err != nil {
		t.Fatal(err)
	}
	metadata := want["metadata"].(map[string]any)
	delete(metadata, "uid")
	delete(metadata, "managedFields")
	delete(metadata["annotations"].(map[string]any), "kubectl.kubernetes.io/last-applied-configuration")
	if got := readObject(t, manifest, false, 1000).Content; !reflect.DeepEqual(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
	delete(want, "status")
	if got := readObject(t, manifest, true, 1000).Content; !reflect.DeepEqual(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}

	if o := readObject(t, "null", true, 1000); o != nil {
		t.Errorf("null is %+v", o)
	}
	big := strings.Repeat("x", 2000)
	// Who owns it is needed also if the rest can't be judged.
	owned := readObject(t, `{"metadata": {"annotations": {"a": "`+big+`"}, "name": "x", "ownerReferences": [{"kind": "Y"}]}}`, true, 1000)
	if owned.Content != nil || owned.Name != "x" || !reflect.DeepEqual(owned.Owners, []any{map[string]any{"kind": "Y"}}) {
		t.Errorf("name %q, owners %v", owned.Name, owned.Owners)
	}
	for name, tt := range map[string]struct {
		source       string
		big, tooDeep bool
	}{
		"big value":        {`{"a": "` + big + `"}`, true, false},
		"big key":          {`{"a": {"` + big + `": 1}}`, true, false},
		"many items":       {`{"a": [` + strings.Repeat("0,", 2000) + `0]}`, true, false},
		"many empty lists": {`{"a": [` + strings.Repeat("[],", 2000) + `0]}`, true, false},
		"a long number":    {`{"a": 1` + strings.Repeat("0", 100) + `}`, true, false},
		"managed fields":   {`{"metadata": {"managedFields": ["` + big + `"]}}`, false, false},
		"last applied":     {`{"metadata": {"annotations": {"kubectl.kubernetes.io/last-applied-configuration": "` + big + `"}}}`, false, false},
		"status":           {`{"status": "` + big + `"}`, false, false},
		"escapes":          {`{"a": "` + strings.Repeat(`\u003c`, 900) + `"}`, false, false},
		"deep":             {`{"a": ` + strings.Repeat("[", 9999) + strings.Repeat("]", 9999) + `}`, false, true},
	} {
		o := readObject(t, tt.source, true, 1000)
		if o.TooBig != tt.big && !tt.tooDeep || o.TooDeep != tt.tooDeep && !tt.big || (o.Content == nil) != (tt.big || tt.tooDeep) {
			t.Errorf("%s: too big %v, too deep %v", name, o.TooBig, o.TooDeep)
		}
		if Compare(o, readObject(t, tt.source, true, 0)) != Unchanged {
			t.Errorf("%s: not equal to itself", name)
		}
	}
	for _, source := range []string{"", "1", "[]", `{"a": 1`, `{"metadata": 1}`, `{"a" 1}`} {
		if _, err := ReadObject(json.NewDecoder(strings.NewReader(source)), true, 1000); err == nil {
			t.Errorf("%q is accepted", source)
		}
	}
}

// TestReadObjectLimit checks that nothing is refused that would fit as YAML.
func TestReadObjectLimit(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	var value func(depth int) any
	text := func() string {
		words := []string{"a", "true", "1", " x", "long words in a line ", "\n", "\t", "<&>", "é", "😀", "'", "\"", "\x01", "#", ": "}
		var b strings.Builder
		for range random.IntN(12) {
			b.WriteString(words[random.IntN(len(words))])
		}
		return b.String()
	}
	value = func(depth int) any {
		switch kind := random.IntN(8); {
		case kind < 2 && depth > 0:
			object := map[string]any{}
			for range random.IntN(5) {
				object[text()] = value(depth - 1)
			}
			return object
		case kind < 4 && depth > 0:
			list := []any{}
			for range random.IntN(5) {
				list = append(list, value(depth-1))
			}
			return list
		case kind == 4:
			return nil
		case kind == 5:
			return random.IntN(2) == 0
		case kind == 6:
			return random.IntN(1000)
		}
		return text()
	}
	for range 5000 {
		object := map[string]any{"metadata": map[string]any{"labels": value(2)}, "spec": value(5)}
		data, err := json.Marshal(object)
		if err != nil {
			t.Fatal(err)
		}
		rendered, err := render(object, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		if o := readObject(t, string(data), true, max(len(rendered), 1)); o.TooBig {
			t.Fatalf("%d bytes are too big:\n%s\n%s", len(rendered), data, rendered)
		}
	}
}
