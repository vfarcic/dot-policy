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
	"maps"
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

// Compare compares two versions of an object without what Kubernetes maintains. Both have
// to be read with the same setting for the status. Unlike the judges it sees the
// last-applied annotation.
func Compare(before, after *Object) Change {
	if before == nil || after == nil ||
		!maps.Equal(before.fields, after.fields) || !maps.Equal(before.metadata, after.metadata) {
		return Changed
	}
	if slices.Equal(before.finalizers, after.finalizers) {
		return Unchanged
	}
	if !before.deleted {
		return Changed
	}
	for _, finalizer := range after.finalizers {
		if !slices.Contains(before.finalizers, finalizer) {
			return Changed
		}
	}
	return FinalizersRemoved
}
