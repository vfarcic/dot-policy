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

// Package redact replaces secret values in a manifest with a marker, on a
// best-effort basis: it can't find every secret. It recognizes field names,
// known formats, CRD fields with "format: password" and paths the user adds.
package redact

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strings"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
)

const (
	// Marker replaces a redacted value, so that a judge knows there was one.
	Marker = "<redacted>"

	// LastAppliedAnnotation holds a second copy of the whole manifest.
	LastAppliedAnnotation = "kubectl.kubernetes.io/last-applied-configuration"
)

// Redacted says what was removed from a manifest.
type Redacted struct {
	Values Values
	// Paths are the fields that held the values, such as
	// spec.containers[0].env[1].value. They never contain a value. A secret inside
	// a string that holds YAML or JSON has the path of that string. There are at
	// most 100.
	Paths []string
}

const (
	maxPaths     = 100
	maxPathBytes = 500
)

// Manifest redacts obj in place and returns what it removed. schema is the one of
// the object's CRD, or nil. It also drops every last-applied annotation, or hides
// its value in a string that holds YAML or JSON.
//
// The data of Secrets embedded in the object, such as in a List or in a string
// that holds YAML, is redacted. Refusing an object that is itself a Secret is up
// to the caller.
//
// maxBytes is the size the caller allows for a manifest. The work is limited to a
// multiple of it, whatever obj holds. The error is ErrTooMuchWork or ctx's. Then
// obj may still hold secrets.
func Manifest(ctx context.Context, obj map[string]any, schema *apiextensionsv1.JSONSchemaProps, paths []Path, maxBytes int) (
	Redacted, error) {
	r := &redactor{values: map[string]struct{}{}}
	r.finder = finder{work: newBudget(ctx, workPerByte*maxBytes), found: func(secret string) { r.values[secret] = struct{}{} }}
	var active [][]string
	for _, p := range paths {
		active = addPath(active, p.segments)
	}
	r.object(obj, schema, active, false)
	if r.work.err != nil {
		return Redacted{}, r.work.err
	}
	return Redacted{Values: newValues(r.values), Paths: r.paths}, nil
}

// IsSecret reports whether the object is a core Secret or a list of them.
func IsSecret(obj map[string]any) bool {
	kind, _ := obj["kind"].(string)
	apiVersion, _ := obj["apiVersion"].(string)
	return isSecretKind(kind, apiVersion)
}

type redactor struct {
	finder
	values map[string]struct{}

	path  []string // segments that lead to the current value
	noted bool     // the current path is in paths
	paths []string
	// renamed numbers the keys that were redacted.
	renamed int
}

// at calls visit for the value below segment.
func (r *redactor) at(segment string, visit func()) {
	r.path = append(r.path, segment)
	r.noted = false
	visit()
	r.path = r.path[:len(r.path)-1]
	r.noted = false
}

var plainKey = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func keySegment(key string) string {
	if plainKey.MatchString(key) {
		return "." + key
	}
	return fmt.Sprintf("[%q]", key)
}

// note adds the current path to paths.
func (r *redactor) note() {
	if r.noted || len(r.paths) >= maxPaths {
		return
	}
	r.noted = true
	path := strings.TrimPrefix(strings.Join(r.path, ""), ".")
	if len(path) > maxPathBytes {
		path = strings.ToValidUTF8(path[:maxPathBytes], "") + "…"
	}
	r.paths = append(r.paths, path)
}

// value returns the redacted v. active holds what is left of each configured path
// that led here.
func (r *redactor) value(v any, schema *apiextensionsv1.JSONSchemaProps, active [][]string, secret bool) any {
	if schema != nil && schema.Format == "password" {
		return r.all(v)
	}
	switch v := v.(type) {
	case map[string]any:
		r.object(v, schema, active, secret)
		return v
	case []any:
		r.list(v, schema, active, secret)
		return v
	case string:
		if secret {
			return r.all(v)
		}
		return r.string(v, nil)
	}
	return v
}

func (r *redactor) object(obj map[string]any, schema *apiextensionsv1.JSONSchemaProps, active [][]string, secret bool) {
	if IsSecret(obj) {
		r.secretData(obj)
		// A SecretList's items don't have to name their kind.
		if items, ok := obj[itemsField].([]any); ok {
			r.at("."+itemsField, func() {
				for i, item := range items {
					if item, ok := item.(map[string]any); ok {
						r.at(fmt.Sprintf("[%d]", i), func() { r.secretData(item) })
					}
				}
			})
		}
	}
	secretPair := namesSecret(func(yield func(string, string) bool) {
		for key, v := range obj {
			if text, ok := v.(string); ok && !yield(key, text) {
				return
			}
		}
	})
	r.fields(obj, func(key string, v any) any {
		next, whole := advance(active, key)
		strength := classify(key)
		// "password: 12345" is a secret, "maxTokens: 4096" isn't.
		if whole || secretPair && isPairValue(key) || strength == strong && number(v) {
			return r.all(v)
		}
		childSecret := strength != notSensitive || secret && !isReferenceField(maps.Keys(obj), key)
		return r.value(v, childSchema(schema, key), next, childSecret)
	})
}

// fields replaces every field of obj with what redact returns, and drops the
// last-applied annotation. A key in a known secret format is replaced too.
func (r *redactor) fields(obj map[string]any, redact func(key string, v any) any) {
	for _, key := range slices.Sorted(maps.Keys(obj)) {
		if !r.work.spend(nodeCost + 2*len(key)) {
			return
		}
		if key == LastAppliedAnnotation {
			delete(obj, key)
			continue
		}
		name := hide(key, r.formats(key, true))
		r.at(keySegment(name), func() {
			if name != key {
				r.note()
			}
			obj[key] = redact(key, obj[key])
		})
		if name != key {
			unique := name
			for _, taken := obj[unique]; taken; _, taken = obj[unique] {
				r.renamed++
				unique = fmt.Sprintf("%s-%d", name, r.renamed)
			}
			obj[unique] = obj[key]
			delete(obj, key)
		}
	}
}

func (r *redactor) secretData(obj map[string]any) {
	for field, v := range obj {
		if isSecretData(field) {
			r.at(keySegment(field), func() { obj[field] = r.leaves(v) })
		}
	}
}

func (r *redactor) list(list []any, schema *apiextensionsv1.JSONSchemaProps, active [][]string, secret bool) {
	var items *apiextensionsv1.JSONSchemaProps
	if schema != nil && schema.Items != nil {
		items = schema.Items.Schema
	}
	// A path may name the list's items with "*" or leave them out.
	next, whole := advance(active, "")
	for _, path := range active {
		next = addPath(next, path)
	}
	keys := r.keysInList(list)
	commandLine := r.inCommandLine()
	afterFlag := false
	for i, item := range list {
		if !r.work.spend(nodeCost) {
			return
		}
		text, isText := item.(string)
		r.at(fmt.Sprintf("[%d]", i), func() {
			if whole || afterFlag && isText && isFlagValue(text) {
				list[i] = r.all(item)
			} else if len(keys[i]) > 0 && !secret {
				list[i] = r.string(text, keys[i])
			} else {
				list[i] = r.value(item, items, next, secret)
			}
		})
		// Command-line arguments: ["--password", "hunter2"].
		afterFlag = commandLine && isText && isSecretFlag(text)
	}
}

// inCommandLine reports whether the current path leads to a list of arguments, to a
// list in one, or to a string that may hold one.
func (r *redactor) inCommandLine() bool {
	for _, segment := range slices.Backward(r.path) {
		if !strings.HasPrefix(segment, "[") || strings.HasPrefix(segment, `["`) { // not an item
			return holdsCommandLine(segment)
		}
	}
	return false
}

// keysInList finds private keys whose lines are items of the list, also in base64.
// It returns what to hide by item. Every line is hidden by itself: an item between
// two lines isn't part of the key.
func (r *redactor) keysInList(list []any) map[int][]span {
	starts := make([]int, 0, len(list))
	var joined strings.Builder
	for _, item := range list {
		starts = append(starts, joined.Len())
		if text, ok := item.(string); ok {
			joined.WriteString(text)
		}
		joined.WriteByte('\n')
	}
	text := joined.String()
	if !r.work.spend(len(text)) || !mayHoldKey(text) {
		return nil
	}
	var lines []span
	for _, key := range r.keyLines(text) {
		lines = append(lines, key...)
	}
	hidden := map[int][]span{}
	i := 0
	for _, key := range merge(lines) {
		for ; i < len(list) && starts[i] < key.end; i++ {
			item, ok := list[i].(string)
			part := span{max(key.start-starts[i], 0), min(key.end-starts[i], len(item))}
			if ok && part.start < part.end {
				hidden[i] = append(hidden[i], part)
			}
		}
		i = max(i-1, 0) // the next key can start in the same item
	}
	return hidden
}

// all replaces the whole value. What holds no value is kept.
func (r *redactor) all(v any) any {
	if v == nil || v == "" || v == Marker {
		return v
	}
	r.note()
	r.record(v)
	return Marker
}

// leaves replaces every value in v but keeps the keys.
func (r *redactor) leaves(v any) any {
	obj, ok := v.(map[string]any)
	if !ok {
		return r.all(v)
	}
	r.fields(obj, func(_ string, v any) any { return r.leaves(v) })
	return obj
}

// record remembers a removed value and where it was.
func (r *redactor) record(v any) {
	switch v := v.(type) {
	case map[string]any:
		for _, item := range v {
			r.record(item)
		}
	case []any:
		for _, item := range v {
			r.record(item)
		}
	case string:
		if v != Marker {
			r.found(strings.TrimSpace(v))
		}
	case nil, bool:
	default:
		r.found(fmt.Sprint(v))
	}
}

// string redacts what is secret in s, and the spans that are known to be.
func (r *redactor) string(s string, known []span) string {
	spans := append(r.text(s, 0, false, r.inCommandLine()), known...)
	if len(spans) == 0 {
		return s
	}
	r.note()
	s = hide(s, spans)
	r.work.spend(len(s))
	return s
}

func number(v any) bool {
	switch v.(type) {
	case int64, float64, int, json.Number:
		return true
	}
	return false
}

func childSchema(schema *apiextensionsv1.JSONSchemaProps, key string) *apiextensionsv1.JSONSchemaProps {
	if schema == nil {
		return nil
	}
	if child, ok := schema.Properties[key]; ok {
		return &child
	}
	if schema.AdditionalProperties != nil {
		return schema.AdditionalProperties.Schema
	}
	return nil
}

// Values are the secrets removed from a manifest. They must not be logged.
type Values struct {
	// longest first, so that a secret containing another is removed whole
	sorted []string
}

// minScrubbed is the length below which removing a value from an explanation
// would garble it: "8" or "on" appear in any text.
const minScrubbed = 4

func newValues(set map[string]struct{}) Values {
	var v Values
	for value := range set {
		if value = strings.TrimSpace(value); len(value) >= minScrubbed {
			v.sorted = append(v.sorted, value)
		}
	}
	slices.SortFunc(v.sorted, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	return v
}

// String keeps the values out of logs.
func (v Values) String() string { return fmt.Sprintf("%d redacted values", len(v.sorted)) }

// GoString keeps the values out of %#v.
func (v Values) GoString() string { return v.String() }

// Scrub removes the values, and anything in a known secret format, from text that
// is about to be shown or logged. Values shorter than four characters stay.
func (v Values) Scrub(text string) string {
	for _, value := range v.sorted {
		text = strings.ReplaceAll(text, value, Marker)
	}
	f := finder{work: newBudget(context.Background(), math.MaxInt), found: func(string) {}}
	return hide(text, f.formats(text, false))
}
