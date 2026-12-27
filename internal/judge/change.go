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
	"reflect"
	"slices"
)

// Change says how an update changes an object.
type Change int

const (
	// Unchanged means that at most what Kubernetes maintains differs.
	Unchanged Change = iota
	// FinalizersRemoved means that the object is being deleted and nothing but
	// finalizers were removed.
	FinalizersRemoved
	// Changed is everything else.
	Changed
)

const (
	metadataField   = "metadata"
	finalizersField = "finalizers"
	statusField     = "status"
)

// Compare compares two versions of an object without what Kubernetes maintains. It
// doesn't modify them. Unlike the judges it sees the last-applied annotation.
func Compare(before, after map[string]any, hasStatusSubresource bool) Change {
	x, xFinalizers := withoutMaintained(before, hasStatusSubresource)
	y, yFinalizers := withoutMaintained(after, hasStatusSubresource)
	if !reflect.DeepEqual(x, y) {
		return Changed
	}
	if reflect.DeepEqual(xFinalizers, yFinalizers) {
		return Unchanged
	}
	metadata, _ := before[metadataField].(map[string]any)
	if deleted, _ := metadata["deletionTimestamp"].(string); deleted == "" {
		return Changed
	}
	for _, finalizer := range yFinalizers {
		if !slices.Contains(xFinalizers, finalizer) {
			return Changed
		}
	}
	return FinalizersRemoved
}

// withoutMaintained returns a shallow copy, and the finalizers separately. Fields that
// are absent and fields that are empty are the same.
func withoutMaintained(object map[string]any, hasStatusSubresource bool) (map[string]any, []any) {
	rest := map[string]any{}
	for field, value := range object {
		if field != metadataField && (field != statusField || !hasStatusSubresource) {
			rest[field] = value
		}
	}
	metadata, _ := object[metadataField].(map[string]any)
	kept := map[string]any{}
	for field, value := range metadata {
		if field != finalizersField && !slices.Contains(maintainedMetadata, field) && !isEmpty(value) {
			kept[field] = value
		}
	}
	rest[metadataField] = kept
	finalizers, _ := metadata[finalizersField].([]any)
	if len(finalizers) == 0 {
		finalizers = nil
	}
	return rest, finalizers
}

func isEmpty(value any) bool {
	switch v := value.(type) {
	case map[string]any:
		return len(v) == 0
	case []any:
		return len(v) == 0
	}
	return value == nil
}
