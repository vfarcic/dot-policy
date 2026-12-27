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

// Package match decides which resources a Rule covers. It never talks to a cluster.
package match

import (
	"slices"
	"strings"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
)

const wildcard = "*"

// Resource identifies what a request to the Kubernetes API acts on.
type Resource struct {
	// Group is the API group, empty for the core group.
	Group string
	// Resource is the lowercase plural name, without a subresource.
	Resource string
	// Subresource is empty for the resource itself.
	Subresource string
	// Namespaced is false for cluster-scoped resources. It decides whether
	// Namespace counts: admission requests for Namespace objects, which are
	// cluster-scoped, carry the object's own name as the namespace.
	Namespaced bool
	// Namespace is ignored unless Namespaced is true.
	Namespace string
}

// DefaultExcludedNamespaces returns the system namespaces no rule covers unless
// the user changes the list. ownNamespace is the one dot-policy runs in.
func DefaultExcludedNamespaces(ownNamespace string) []string {
	namespaces := []string{"kube-system", "kube-public", "kube-node-lease"}
	if ownNamespace != "" {
		namespaces = append(namespaces, ownNamespace)
	}
	return namespaces
}

// Covers reports whether a rule with the given match applies to the resource.
// excludedNamespaces are excluded in addition to the match's own exclusions and
// may contain wildcards too. Empty Resources and Scope mean "*", as they do once
// the API server has applied the defaults.
func Covers(m policyv1alpha1.RuleMatch, r Resource, excludedNamespaces []string) bool {
	if neverCovered(r) {
		return false
	}
	if !slices.ContainsFunc(m.APIGroups, func(pattern string) bool { return groupMatches(pattern, r.Group) }) {
		return false
	}
	if len(m.Resources) > 0 && !slices.Contains(m.Resources, wildcard) && !slices.Contains(m.Resources, r.Resource) {
		return false
	}
	if !scopeMatches(m.Scope, r.Namespaced) {
		return false
	}
	if !r.Namespaced {
		return true
	}
	excluded := func(pattern string) bool { return globMatches(pattern, r.Namespace) }
	return !slices.ContainsFunc(excludedNamespaces, excluded) &&
		!slices.ContainsFunc(m.Namespaces.Exclude, excluded)
}

// neverCovered holds the exclusions no rule can override. The CEL validation on
// RuleMatch rejects rules that select nothing else; change them together.
func neverCovered(r Resource) bool {
	if r.Subresource != "" && !carriesPod(r) {
		return true
	}
	switch r.Group {
	case "authentication.k8s.io", "authorization.k8s.io":
		// Queries, not stored objects. A TokenReview holds a live bearer token.
		return true
	case policyv1alpha1.SchemeGroupVersion.Group:
		// A badly worded rule could otherwise reject the edit that fixes it.
		return true
	case "wgpolicyk8s.io", "openreports.io":
		// Policy reports: audit would otherwise judge its own output.
		return true
	case "":
		return r.Resource == "secrets" || r.Resource == "events"
	case "events.k8s.io":
		return r.Resource == "events"
	case "coordination.k8s.io":
		return r.Resource == "leases"
	}
	return false
}

// carriesPod reports whether the subresource's requests contain the whole Pod, so
// that rules on pods apply to them. Otherwise `kubectl debug`, for example, could
// add a container no rule sees.
//
// Most other subresources, such as scale or exec, don't carry the manifest. status
// and namespaces/finalize do, and for some built-in kinds such requests can also
// change labels or annotations, which no rule sees. The PRD keeps open whether the
// webhook should judge those (prds/1-admission-controller.md, "What counts as a
// change").
func carriesPod(r Resource) bool {
	return r.Group == "" && r.Resource == "pods" &&
		(r.Subresource == "ephemeralcontainers" || r.Subresource == "resize")
}

func groupMatches(pattern, group string) bool {
	if pattern == wildcard || pattern == group {
		return true
	}
	// "*.example.com" keeps its leading dot as the suffix, so neither
	// "example.com" nor "badexample.com" matches.
	suffix, ok := strings.CutPrefix(pattern, wildcard)
	return ok && strings.HasPrefix(suffix, ".") && len(group) > len(suffix) && strings.HasSuffix(group, suffix)
}

func scopeMatches(scope policyv1alpha1.MatchScope, namespaced bool) bool {
	switch scope {
	case "", policyv1alpha1.AllScopes:
		return true
	case policyv1alpha1.NamespacedScope:
		return namespaced
	case policyv1alpha1.ClusterScope:
		return !namespaced
	}
	return false
}

// globMatches matches name against a pattern in which "*" stands for any number
// of characters.
func globMatches(pattern, name string) bool {
	parts := strings.Split(pattern, wildcard)
	if len(parts) == 1 {
		return pattern == name
	}
	rest, ok := strings.CutPrefix(name, parts[0])
	if !ok {
		return false
	}
	last := len(parts) - 1
	for _, part := range parts[1:last] {
		if _, rest, ok = strings.Cut(rest, part); !ok {
			return false
		}
	}
	return strings.HasSuffix(rest, parts[last])
}
