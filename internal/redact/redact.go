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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"sigs.k8s.io/yaml"
)

const (
	// Marker replaces a redacted value, so that a judge knows there was one.
	Marker = "<redacted>"

	// LastAppliedAnnotation holds a second copy of the whole manifest.
	LastAppliedAnnotation = "kubectl.kubernetes.io/last-applied-configuration"

	// maxEmbedded limits how deep manifests inside strings inside manifests are
	// parsed. Known formats are still found below it.
	maxEmbedded = 4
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
// the object's CRD, or nil. It also drops every last-applied annotation.
//
// The data of Secrets embedded in the object, such as in a List or in a string
// that holds YAML, is redacted. Refusing an object that is itself a Secret is up
// to the caller, and so is limiting obj's size: see RenderedSize.
//
// The only error is ctx's. Then obj may still hold secrets.
func Manifest(ctx context.Context, obj map[string]any, schema *apiextensionsv1.JSONSchemaProps, paths []Path) (Redacted, error) {
	r := &redactor{ctx: ctx, values: map[string]struct{}{}, budget: expansionBudget}
	active := make([][]string, 0, len(paths))
	for _, p := range paths {
		active = append(active, p.segments)
	}
	r.object(obj, schema, active, false)
	if r.err != nil {
		return Redacted{}, r.err
	}
	return Redacted{Values: newValues(r.values), Paths: r.paths}, nil
}

// IsSecret reports whether the object is a core Secret or a list of them.
func IsSecret(obj map[string]any) bool {
	kind, _ := obj["kind"].(string)
	apiVersion, _ := obj["apiVersion"].(string)
	return !strings.Contains(apiVersion, "/") &&
		(strings.EqualFold(kind, "Secret") || strings.EqualFold(kind, "SecretList"))
}

type redactor struct {
	ctx context.Context
	err error // ctx's

	values   map[string]struct{}
	embedded int
	// budget is how many bytes the documents in the manifest's strings may still
	// grow by, all together.
	budget int

	path  []string // segments that lead to the current value
	noted bool     // the current path is in paths
	paths []string
	// renamed numbers the keys that were redacted.
	renamed int
}

// stopped reports whether to give up.
func (r *redactor) stopped() bool {
	if r.err == nil {
		r.err = r.ctx.Err()
	}
	return r.err != nil
}

// at calls visit for the value below segment. Inside a string, the path stays that
// of the string.
func (r *redactor) at(segment string, visit func()) {
	if r.embedded > 0 {
		visit()
		return
	}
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
func (r *redactor) value(v any, schema *apiextensionsv1.JSONSchemaProps, active [][]string, sensitive bool) any {
	if schema != nil && schema.Format == "password" {
		return r.all(v)
	}
	switch v := v.(type) {
	case map[string]any:
		r.object(v, schema, active, sensitive)
		return v
	case []any:
		r.list(v, schema, active, sensitive)
		return v
	case string:
		if sensitive {
			return r.all(v)
		}
		return r.text(v)
	}
	return v
}

func (r *redactor) object(obj map[string]any, schema *apiextensionsv1.JSONSchemaProps, active [][]string, sensitive bool) {
	if IsSecret(obj) {
		r.secretData(obj)
		// A SecretList's items don't have to name their kind.
		if items, ok := obj["items"].([]any); ok {
			r.at(".items", func() {
				for i, item := range items {
					if item, ok := item.(map[string]any); ok {
						r.at(fmt.Sprintf("[%d]", i), func() { r.secretData(item) })
					}
				}
			})
		}
	}
	secretPair := namesSecret(obj)
	r.fields(obj, func(key string, v any) any {
		next, whole := advance(active, key)
		strength := classify(key)
		// "password: 12345" is a secret, "maxTokens: 4096" isn't.
		if whole || secretPair && isPairValue(key) || strength == strong && number(v) {
			return r.all(v)
		}
		childSensitive := strength != notSensitive || sensitive && !isReferenceField(obj, key)
		return r.value(v, childSchema(schema, key), next, childSensitive)
	})
}

// fields replaces every field of obj with what redact returns, and drops the
// last-applied annotation. A key in a known secret format is replaced too.
func (r *redactor) fields(obj map[string]any, redact func(key string, v any) any) {
	for _, key := range slices.Sorted(maps.Keys(obj)) {
		if r.stopped() {
			return
		}
		if key == LastAppliedAnnotation {
			delete(obj, key)
			continue
		}
		var secrets []any
		name := redactFormats(key, func(secret any) { secrets = append(secrets, secret) })
		r.at(keySegment(name), func() {
			for _, secret := range secrets {
				r.record(secret)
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
	for _, field := range []string{"data", "stringData"} {
		if v, ok := obj[field]; ok {
			r.at(keySegment(field), func() { obj[field] = r.leaves(v) })
		}
	}
}

func (r *redactor) list(list []any, schema *apiextensionsv1.JSONSchemaProps, active [][]string, sensitive bool) {
	var items *apiextensionsv1.JSONSchemaProps
	if schema != nil && schema.Items != nil {
		items = schema.Items.Schema
	}
	// A path may name the list's items with "*" or leave them out.
	next, whole := advance(active, "")
	next = append(next, active...)
	afterFlag := false
	for i, item := range list {
		if r.stopped() {
			return
		}
		text, isText := item.(string)
		r.at(fmt.Sprintf("[%d]", i), func() {
			if whole || isText && afterFlag && !strings.HasPrefix(text, "-") {
				list[i] = r.all(item)
			} else {
				list[i] = r.value(item, items, next, sensitive)
			}
		})
		// Command-line arguments: ["--password", "hunter2"].
		afterFlag = isText && strings.HasPrefix(text, "-") && !strings.Contains(text, "=") &&
			classify(text) != notSensitive
	}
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
	r.note()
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
			r.values[v] = struct{}{}
		}
	case nil, bool:
	default:
		r.values[fmt.Sprint(v)] = struct{}{}
	}
}

// text redacts secrets inside a string, which may hold YAML or JSON.
func (r *redactor) text(s string) string {
	if r.embedded < maxEmbedded && mayHoldDocument(s) {
		r.embedded++
		s = r.documents(s)
		r.embedded--
	}
	return redactFormats(s, r.record)
}

func mayHoldDocument(s string) bool {
	trimmed := strings.TrimSpace(s)
	return strings.Contains(s, "\n") || strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")
}

// expansionBudget limits how much the documents inside a manifest's strings may
// grow, in bytes, when aliases are replaced with what they stand for and when a
// document is written back indented. Without it, a few kilobytes could become
// gigabytes. Beyond it, documents stay as they are, and only known formats are
// redacted in them.
const expansionBudget = 256 << 10

// documents redacts the YAML or JSON documents in s. A document without secrets,
// or one that isn't an object or a list, keeps its text.
func (r *redactor) documents(s string) string {
	parts := strings.Split(s, "\n---")
	for i, part := range parts {
		if r.stopped() {
			break
		}
		// What follows the separator on its line is a comment or a document.
		redacted, ok := r.document([]byte(part))
		if !ok {
			continue
		}
		parts[i] = redacted
		if i > 0 {
			parts[i] = "\n" + parts[i]
		}
	}
	return strings.Join(parts, "\n---")
}

// document returns false if the text can stay as it is.
func (r *redactor) document(text []byte) (string, bool) {
	aliases := aliasCost(text)
	if aliases > r.budget {
		return "", false
	}
	r.budget -= aliases
	var doc any
	if yaml.Unmarshal(text, &doc) != nil {
		return "", false
	}
	switch doc.(type) {
	case map[string]any, []any:
	default:
		return "", false
	}
	growth := RenderedSize(doc, len(text)+r.budget) - len(text)
	if growth > r.budget {
		return "", false
	}
	before, err := json.Marshal(doc)
	if err != nil {
		return "", false
	}
	doc = r.value(doc, nil, nil, false)
	after, err := json.Marshal(doc)
	if err != nil || bytes.Equal(before, after) {
		return "", false
	}
	r.budget -= max(growth, 0)
	out, err := yaml.JSONToYAML(after)
	if err != nil {
		return "", false
	}
	return strings.TrimSuffix(string(out), "\n"), true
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
	return redactProse(text, func(any) {})
}
