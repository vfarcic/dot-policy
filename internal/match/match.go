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

	"k8s.io/apimachinery/pkg/runtime/schema"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/kinds"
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
	excluded := []string{systemNamespace, "kube-public", "kube-node-lease"}
	if ownNamespace != "" {
		excluded = append(excluded, ownNamespace)
	}
	return excluded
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

// Never lists what no rule can cover. The resource "*" stands for the whole group. The
// CEL validation on RuleMatch rejects rules that select nothing else; change them
// together.
var Never = []schema.GroupResource{
	// Queries, not stored objects. A TokenReview holds a live bearer token.
	{Group: "authentication.k8s.io", Resource: wildcard},
	{Group: "authorization.k8s.io", Resource: wildcard},
	// A badly worded rule could otherwise reject the edit that fixes it.
	{Group: policyv1alpha1.SchemeGroupVersion.Group, Resource: wildcard},
	// Policy reports: audit would otherwise judge its own output.
	{Group: "wgpolicyk8s.io", Resource: wildcard},
	{Group: "openreports.io", Resource: wildcard},
	{Resource: "secrets"},
	{Resource: "events"},
	{Group: "events.k8s.io", Resource: "events"},
	{Group: "coordination.k8s.io", Resource: "leases"},
}

func neverCovered(r Resource) bool {
	if r.Subresource != "" && !carriesObject(r) {
		return true
	}
	return slices.ContainsFunc(Never, func(n schema.GroupResource) bool {
		return n.Group == r.Group && (n.Resource == wildcard || n.Resource == r.Resource)
	})
}

// StatusSubresource is the subresource that Kubernetes' controllers write.
const StatusSubresource = "status"

// Subresources are those other than status whose requests carry the whole object and
// can change what a rule may be about, so that the rules on the resource apply to
// them. Otherwise `kubectl debug`, for example, could add a container no rule sees.
//
// Most other subresources, such as scale or exec, don't carry the object.
var Subresources = map[schema.GroupResource][]string{
	{Resource: pods}:       {"ephemeralcontainers", "resize"},
	{Resource: namespaces}: {"finalize"},
	{Group: certificatesGroup, Resource: "certificatesigningrequests"}: {"approval"},
}

// StatusCarriesObject reports whether requests to status can also change metadata,
// as they can for most kinds built into Kubernetes. For custom resources the API
// server drops such changes.
func StatusCarriesObject(group string) bool { return kinds.IsBuiltInGroup(group) }

func carriesObject(r Resource) bool {
	return r.Subresource == StatusSubresource && StatusCarriesObject(r.Group) ||
		slices.Contains(Subresources[schema.GroupResource{Group: r.Group, Resource: r.Resource}], r.Subresource)
}

// ExpandGroups returns those of the groups that a rule's patterns select, without the
// ones no rule can cover, sorted.
func ExpandGroups(patterns, groups []string) []string {
	var expanded []string
	for _, group := range groups {
		never := slices.Contains(Never, schema.GroupResource{Group: group, Resource: wildcard})
		if !never && slices.ContainsFunc(patterns, func(pattern string) bool { return groupMatches(pattern, group) }) {
			expanded = append(expanded, group)
		}
	}
	slices.Sort(expanded)
	return slices.Compact(expanded)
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
