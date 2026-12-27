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

package match

import (
	"slices"
	"time"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
)

// Exemption returns the exemption because of which the rule doesn't apply to the
// resource with this name, or nil. If there are several, it returns the one that ends
// last.
func Exemption(exemptions []policyv1alpha1.Exemption, rule string, r Resource, name string, now time.Time) *policyv1alpha1.Exemption {
	// Requests for Namespace objects carry their own name as the namespace.
	if !r.Namespaced || r.Namespace == "" || name == "" {
		return nil
	}
	resource := policyv1alpha1.ExemptedResource{APIGroup: r.Group, Resource: r.Resource, Name: name}
	var found *policyv1alpha1.Exemption
	for i := range exemptions {
		e := &exemptions[i]
		if e.Namespace != r.Namespace || !InEffect(e, now) ||
			!slices.Contains(e.Spec.Rules, rule) || !slices.Contains(e.Spec.Resources, resource) {
			continue
		}
		if found == nil || found.Spec.ExpiresAt != nil &&
			(e.Spec.ExpiresAt == nil || found.Spec.ExpiresAt.Before(e.Spec.ExpiresAt)) {
			found = e
		}
	}
	return found
}

// InEffect reports whether the exemption has neither expired nor been deleted.
func InEffect(e *policyv1alpha1.Exemption, now time.Time) bool {
	return e.DeletionTimestamp == nil && (e.Spec.ExpiresAt == nil || now.Before(e.Spec.ExpiresAt.Time))
}
