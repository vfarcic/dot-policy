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
	"crypto/sha256"
	"slices"
	"time"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
)

// Exemptions finds exemptions by the resources they name. Whoever may write exemptions in
// one namespace can write any number of them, so nothing may search them all for every
// resource. It keeps pointers to the exemptions, which must not change.
type Exemptions map[exemptedID][]*policyv1alpha1.Exemption

// exemptedID is a hash, because names can be long and there can be very many.
type exemptedID [sha256.Size / 2]byte

func newExemptedID(namespace, group, resource, name string) exemptedID {
	// Only the name could have a slash.
	sum := sha256.Sum256([]byte(namespace + "/" + group + "/" + resource + "/" + name))
	return exemptedID(sum[:len(exemptedID{})])
}

// NewExemptions returns an index of the exemptions.
func NewExemptions(list []policyv1alpha1.Exemption) Exemptions {
	x := Exemptions{}
	for i := range list {
		x.Add(&list[i])
	}
	return x
}

// Add adds an exemption, which must not be in the index yet.
func (x Exemptions) Add(e *policyv1alpha1.Exemption) {
	for _, r := range e.Spec.Resources {
		id := newExemptedID(e.Namespace, r.APIGroup, r.Resource, r.Name)
		x[id] = append(x[id], e)
	}
}

// Remove removes an exemption. It must be the same pointer that was added.
func (x Exemptions) Remove(e *policyv1alpha1.Exemption) {
	for _, r := range e.Spec.Resources {
		id := newExemptedID(e.Namespace, r.APIGroup, r.Resource, r.Name)
		x[id] = slices.DeleteFunc(x[id], func(other *policyv1alpha1.Exemption) bool { return other == e })
		if len(x[id]) == 0 {
			delete(x, id)
		}
	}
}

// Find returns the exemptions because of which some of the rules don't apply to the resource
// with this name, by the name of the rule. If a rule has several, it is the one that ends last.
func (x Exemptions) Find(rules []*policyv1alpha1.Rule, r Resource, name string, now time.Time) map[string]*policyv1alpha1.Exemption {
	// Requests for Namespace objects carry their own name as the namespace.
	if len(x) == 0 || len(rules) == 0 || !r.Namespaced || r.Namespace == "" || name == "" {
		return nil
	}
	candidates := x[newExemptedID(r.Namespace, r.Group, r.Resource, name)]
	if len(candidates) == 0 {
		return nil
	}
	// Thousands can name the same resource, with 50 rules each, so they are read only once.
	open := make(map[string]bool, len(rules)) // rules for which a better exemption can come
	for _, rule := range rules {
		open[rule.Name] = true
	}
	found := map[string]*policyv1alpha1.Exemption{}
	for _, e := range candidates {
		if len(open) == 0 {
			break
		}
		// The ID is a hash, and namespaces decide who can exempt what.
		if e.Namespace != r.Namespace || !InEffect(e, now) {
			continue
		}
		for _, rule := range e.Spec.Rules {
			if !open[rule] {
				continue
			}
			if old := found[rule]; old == nil || e.Spec.ExpiresAt == nil || old.Spec.ExpiresAt.Before(e.Spec.ExpiresAt) {
				found[rule] = e
			}
			if e.Spec.ExpiresAt == nil {
				delete(open, rule)
			}
		}
	}
	return found
}

// InEffect reports whether the exemption has neither expired nor been deleted.
func InEffect(e *policyv1alpha1.Exemption, now time.Time) bool {
	return e.DeletionTimestamp == nil && (e.Spec.ExpiresAt == nil || now.Before(e.Spec.ExpiresAt.Time))
}
