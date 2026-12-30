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
	"cmp"
	"regexp"
	"slices"
	"strings"
)

// span is a part of a text that is a secret, as byte offsets.
type span struct{ start, end int }

// finder finds secrets in text. It never changes the text: it returns where the
// secrets are, and hide replaces them all at once. What is around them stays as it
// is, so the result is at most one marker per secret longer than the text.
type finder struct {
	work *budget
	// found is called with every secret, as it is when all quoting is removed.
	found func(secret string)
}

// maxEmbedded limits how deep documents inside strings inside documents are
// parsed. Below it, a string is searched as text only.
const maxEmbedded = 4

// text finds the secrets in a string, which may hold YAML or JSON. known says that
// the string was already searched as text, as part of the document that holds it.
// commandLine says that a list in the string holds arguments.
func (f *finder) text(s string, depth int, known, commandLine bool) []span {
	var spans []span
	if !known {
		spans = f.formats(s, true)
	}
	if depth < maxEmbedded && mayHoldDocument(s) {
		spans = append(spans, f.documents(s, depth, commandLine)...)
	}
	return spans
}

// oneLineField is YAML on one line whose value can hold more than a word, such as
// a: '{"password": "x"}'.
var oneLineField = regexp.MustCompile(`^[^\s:]{1,100}:[ \t]+["'{\[!&]`)

// mayHoldDocument rules out most strings that aren't worth parsing.
func mayHoldDocument(s string) bool {
	trimmed := strings.TrimSpace(s)
	return strings.Contains(trimmed, "\n") || strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") ||
		oneLineField.MatchString(trimmed)
}

// hide replaces the spans, which may overlap, with the marker.
func hide(s string, spans []span) string {
	if len(spans) == 0 {
		return s
	}
	var out strings.Builder
	at := 0
	for _, hidden := range merge(spans) {
		out.WriteString(s[at:hidden.start])
		out.WriteString(Marker)
		at = hidden.end
	}
	out.WriteString(s[at:])
	return out.String()
}

// merge sorts the spans and joins those that overlap or touch.
func merge(spans []span) []span {
	spans = slices.Clone(spans)
	slices.SortFunc(spans, func(a, b span) int { return cmp.Compare(a.start, b.start) })
	merged := spans[:0]
	for _, next := range spans {
		if next.end <= next.start {
			continue
		}
		if last := len(merged) - 1; last >= 0 && next.start <= merged[last].end {
			merged[last].end = max(merged[last].end, next.end)
		} else {
			merged = append(merged, next)
		}
	}
	return merged
}

func shift(spans []span, by int) []span {
	for i := range spans {
		spans[i].start += by
		spans[i].end += by
	}
	return spans
}
