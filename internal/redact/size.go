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
	"bytes"
	"math"
	"strings"

	yamlv3 "go.yaml.in/yaml/v3"
)

// RenderedSize estimates how many bytes v takes as YAML, without rendering it, and
// stops counting above limit. Indentation is included: a few kilobytes of deeply
// nested braces become many megabytes of YAML.
func RenderedSize(v any, limit int) int {
	total := 0
	addSize(v, 0, limit, &total)
	return total
}

func addSize(v any, depth, limit int, total *int) {
	if *total > limit {
		return
	}
	indent := 2 * depth
	switch v := v.(type) {
	case map[string]any:
		for key, item := range v {
			*total += indent + len(key) + len(": ")
			below := depth + 1
			if _, ok := item.([]any); ok {
				below = depth // a list isn't indented below its key
			}
			addSize(item, below, limit, total)
		}
	case []any:
		for _, item := range v {
			*total += indent + len("- ")
			addSize(item, depth+1, limit, total)
		}
	case string:
		*total += len(v)
		if lines := strings.Count(v, "\n"); lines > 0 {
			*total += lines * indent
		}
	default:
		*total++
	}
}

// nodeCost is what a parsed YAML node counts for besides its text, so that
// repeating many small nodes isn't free.
const nodeCost = 16

// aliasCost returns how much the YAML document in text grows when its aliases are
// replaced with what they stand for, without replacing them. The YAML library
// limits only the number of nodes: a long string repeated a thousand times passes.
// The result is math.MaxInt32 for a document that contains itself or can't be
// parsed.
func aliasCost(text []byte) int {
	if bytes.IndexByte(text, '*') < 0 {
		return 0
	}
	var root yamlv3.Node
	if yamlv3.Unmarshal(text, &root) != nil {
		return math.MaxInt32
	}
	m := measure{expanded: map[*yamlv3.Node]int{}}
	return m.size(&root) - m.own
}

type measure struct {
	expanded map[*yamlv3.Node]int // -1 while a node is being measured
	own      int                  // the size without what aliases add
}

func (m *measure) size(node *yamlv3.Node) int {
	if node.Kind == yamlv3.AliasNode {
		if size, ok := m.expanded[node.Alias]; ok && size >= 0 {
			return size
		}
		return math.MaxInt32
	}
	if node.Anchor != "" {
		m.expanded[node] = -1
	}
	size := nodeCost + len(node.Value)
	m.own += size
	for _, child := range node.Content {
		size = min(size+m.size(child), math.MaxInt32)
	}
	if node.Anchor != "" {
		m.expanded[node] = size
	}
	return size
}
