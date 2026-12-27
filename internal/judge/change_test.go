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
	"testing"

	"sigs.k8s.io/yaml"
)

func TestCompare(t *testing.T) {
	const deleting = `metadata: {deletionTimestamp: "2026-12-27T00:00:00Z", finalizers: [a, b]}`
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
		"finalizer added":          {before: deleting, after: `metadata: {deletionTimestamp: "2026-12-27T00:00:00Z", finalizers: [a, b, c]}`, want: Changed},
		"finalizer and spec":       {before: deleting, after: "metadata: {deletionTimestamp: \"2026-12-27T00:00:00Z\"}\nspec: {a: 1}", want: Changed},
		"finalizer, not deleted":   {before: `metadata: {finalizers: [a]}`, after: `{}`, want: Changed},
		"deletion only in the new": {before: `metadata: {finalizers: [a]}`, after: `metadata: {deletionTimestamp: "2026-12-27T00:00:00Z"}`, want: Changed},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			var before, after map[string]any
			for text, object := range map[string]*map[string]any{"before": &before, "after": &after} {
				source := tt.before
				if text == "after" {
					source = tt.after
				}
				if err := yaml.Unmarshal([]byte(source), object); err != nil {
					t.Fatal(err)
				}
			}
			if got := Compare(before, after, !tt.noStatus); got != tt.want {
				t.Errorf("Compare = %v, want %v", got, tt.want)
			}
		})
	}
}
