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

package crd

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
)

// unsetDescriptions are the lengths tried, in this order, for the descriptions of
// fields the object doesn't set, until everything fits. The last one leaves names
// and types only.
var unsetDescriptions = []int{maxDescription, 150, 60, 0}

const (
	maxDescription = 400 // characters, for fields the object sets
	maxEnum        = 20  // values
	omitted        = "(more fields omitted)"
)

// Describe lists the fields that matter for judging obj, one per line: those it
// sets, then those it could have set next to them, whose descriptions often say
// what the default is. Fields inside objects that obj doesn't set are left out.
// The result has at most maxBytes bytes, and depends on obj's keys but never
// contains its values. It is empty without a schema, and useless once ctx is done.
func Describe(ctx context.Context, obj map[string]any, schema *apiextensionsv1.JSONSchemaProps, maxBytes int) string {
	if schema == nil {
		return ""
	}
	var lines []string
	for _, unsetDescription := range unsetDescriptions {
		lines = fieldLines(ctx, obj, schema, unsetDescription)
		if size(lines) <= maxBytes {
			break
		}
	}
	var out strings.Builder
	for _, line := range lines {
		if size(lines) > maxBytes && out.Len()+len(line)+len(omitted)+1 > maxBytes {
			out.WriteString(omitted)
			break
		}
		out.WriteString(line + "\n")
	}
	return strings.TrimSuffix(out.String(), "\n")
}

func size(lines []string) int {
	total := 0
	for _, line := range lines {
		total += len(line) + 1
	}
	return total
}

func fieldLines(ctx context.Context, obj map[string]any, schema *apiextensionsv1.JSONSchemaProps, unsetDescription int) []string {
	d := describer{ctx: ctx, fields: map[string]field{}, unsetDescription: unsetDescription}
	if text := clean(schema.Description, maxDescription); text != "" {
		d.fields["(kind)"] = field{line: "(kind): " + text, set: true}
	}
	for _, key := range slices.Sorted(maps.Keys(schema.Properties)) {
		switch key {
		case "apiVersion", "kind", "metadata", "status":
			continue
		}
		property := schema.Properties[key]
		d.visit(key, obj[key], &property)
	}
	fields := slices.SortedFunc(maps.Values(d.fields), func(a, b field) int {
		if a.set != b.set {
			if a.set {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.line, b.line)
	})
	lines := make([]string, len(fields))
	for i, f := range fields {
		lines[i] = f.line
	}
	return lines
}

type field struct {
	line string
	set  bool
}

type describer struct {
	ctx              context.Context
	fields           map[string]field
	unsetDescription int // characters
}

// visit records the field at path and, if value is set, everything next to what
// it contains.
func (d describer) visit(path string, value any, schema *apiextensionsv1.JSONSchemaProps) {
	if known, ok := d.fields[path]; !ok || !known.set && value != nil {
		length := d.unsetDescription
		if value != nil {
			length = maxDescription
		}
		d.fields[path] = field{line: describe(path, schema, length), set: value != nil}
	}
	switch value := value.(type) {
	case map[string]any:
		for key := range schema.Properties {
			below := path + "." + key
			if _, known := d.fields[below]; known && value[key] == nil {
				continue // as for every item of a long list
			}
			property := schema.Properties[key]
			d.visit(below, value[key], &property)
		}
		if schema.AdditionalProperties != nil && schema.AdditionalProperties.Schema != nil {
			for key, item := range value {
				if _, declared := schema.Properties[key]; !declared {
					d.visit(path+".*", item, schema.AdditionalProperties.Schema)
				}
			}
		}
	case []any:
		if schema.Items == nil || schema.Items.Schema == nil {
			return
		}
		for _, item := range value {
			if d.ctx.Err() != nil {
				return
			}
			d.visit(path+"[]", item, schema.Items.Schema)
		}
	}
}

func describe(path string, schema *apiextensionsv1.JSONSchemaProps, length int) string {
	kind := schema.Type
	if kind == "" {
		kind = "any"
	}
	details := []string{kind}
	if schema.Default != nil {
		details = append(details, "default "+clean(string(schema.Default.Raw), maxDescription))
	}
	if n := len(schema.Enum); n > 0 && n <= maxEnum {
		values := make([]string, n)
		for i, value := range schema.Enum {
			values[i] = clean(string(value.Raw), maxDescription)
		}
		details = append(details, "one of "+strings.Join(values, " "))
	}
	line := fmt.Sprintf("%s (%s)", path, strings.Join(details, ", "))
	if text := clean(schema.Description, length); text != "" {
		line += ": " + text
	}
	return line
}

// clean puts text on one line and limits it to length characters.
func clean(text string, length int) string {
	runes := []rune(strings.Join(strings.Fields(text), " "))
	switch {
	case length == 0:
		return ""
	case len(runes) > length:
		return string(runes[:length]) + "…"
	}
	return string(runes)
}
