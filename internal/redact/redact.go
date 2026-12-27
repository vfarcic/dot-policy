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
	"encoding/json"
	"fmt"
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

// Manifest redacts obj in place and returns the values it removed. schema is the
// one of the object's CRD, or nil. It also drops every last-applied annotation.
//
// The data of Secrets embedded in the object, such as in a List or in a string
// that holds YAML, is redacted. Refusing an object that is itself a Secret is up
// to the caller.
func Manifest(obj map[string]any, schema *apiextensionsv1.JSONSchemaProps, paths []Path) Values {
	r := &redactor{values: map[string]struct{}{}}
	active := make([][]string, 0, len(paths))
	for _, p := range paths {
		active = append(active, p.segments)
	}
	r.object(obj, schema, active, false)
	return newValues(r.values)
}

// IsSecret reports whether the object is a core Secret or a list of them.
func IsSecret(obj map[string]any) bool {
	kind, _ := obj["kind"].(string)
	apiVersion, _ := obj["apiVersion"].(string)
	return !strings.Contains(apiVersion, "/") &&
		(strings.EqualFold(kind, "Secret") || strings.EqualFold(kind, "SecretList"))
}

type redactor struct {
	values   map[string]struct{}
	embedded int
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
			for _, item := range items {
				if item, ok := item.(map[string]any); ok {
					r.secretData(item)
				}
			}
		}
	}
	secretPair := namesSecret(obj)
	for key, v := range obj {
		if key == LastAppliedAnnotation {
			delete(obj, key)
			continue
		}
		next, whole := advance(active, key)
		switch {
		case whole, secretPair && isPairValue(key):
			obj[key] = r.all(v)
			continue
		}
		strength := classify(key)
		if strength == strong && number(v) {
			// "password: 12345" is a secret, "maxTokens: 4096" isn't.
			obj[key] = r.all(v)
			continue
		}
		childSensitive := strength != notSensitive || sensitive && !isReferenceField(key)
		obj[key] = r.value(v, childSchema(schema, key), next, childSensitive)
	}
}

func (r *redactor) secretData(obj map[string]any) {
	for _, field := range []string{"data", "stringData"} {
		if v, ok := obj[field]; ok {
			obj[field] = r.leaves(v)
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
		text, isText := item.(string)
		switch {
		case whole, isText && afterFlag && !strings.HasPrefix(text, "-"):
			list[i] = r.all(item)
		default:
			list[i] = r.value(item, items, next, sensitive)
		}
		// Command-line arguments: ["--password", "hunter2"].
		afterFlag = isText && strings.HasPrefix(text, "-") && !strings.Contains(text, "=") &&
			classify(text) != notSensitive
	}
}

// all replaces the whole value. What holds no value is kept.
func (r *redactor) all(v any) any {
	if v == nil || v == "" {
		return v
	}
	r.record(v)
	return Marker
}

// leaves replaces every value in v but keeps the keys.
func (r *redactor) leaves(v any) any {
	obj, ok := v.(map[string]any)
	if !ok {
		return r.all(v)
	}
	for key := range obj {
		obj[key] = r.leaves(obj[key])
	}
	return obj
}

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

// documents redacts the YAML or JSON documents in s. A document without secrets,
// or one that isn't an object or a list, keeps its text.
func (r *redactor) documents(s string) string {
	parts := strings.Split(s, "\n---")
	for i, part := range parts {
		// What follows the separator on its line is a comment or a document.
		var doc any
		if yaml.Unmarshal([]byte(part), &doc) != nil {
			continue
		}
		before, err := json.Marshal(doc)
		if err != nil {
			continue
		}
		switch doc.(type) {
		case map[string]any, []any:
		default:
			continue
		}
		doc = r.value(doc, nil, nil, false)
		after, err := json.Marshal(doc)
		if err != nil || string(before) == string(after) {
			continue
		}
		if out, err := yaml.JSONToYAML(after); err == nil {
			parts[i] = strings.TrimSuffix(string(out), "\n")
			if i > 0 {
				parts[i] = "\n" + parts[i]
			}
		}
	}
	return strings.Join(parts, "\n---")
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
	return redactFormats(text, func(any) {})
}
