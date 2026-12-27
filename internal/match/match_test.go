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
	"testing"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
)

const (
	awsWildcard = "*.aws.m.upbound.io"
	s3Group     = "s3.aws.m.upbound.io"
	ownNS       = "dot-policy-system"
	prodNS      = "prod"
)

func TestCovers(t *testing.T) {
	groups := func(g ...string) policyv1alpha1.RuleMatch { return policyv1alpha1.RuleMatch{APIGroups: g} }
	excluding := func(ns ...string) policyv1alpha1.RuleMatch {
		return policyv1alpha1.RuleMatch{
			APIGroups:  []string{"*"},
			Namespaces: policyv1alpha1.NamespaceMatch{Exclude: ns},
		}
	}
	scoped := func(s policyv1alpha1.MatchScope) policyv1alpha1.RuleMatch {
		return policyv1alpha1.RuleMatch{APIGroups: []string{"*"}, Scope: s}
	}
	resources := func(r ...string) policyv1alpha1.RuleMatch {
		return policyv1alpha1.RuleMatch{APIGroups: []string{appsGroup}, Resources: r}
	}
	pods := policyv1alpha1.RuleMatch{APIGroups: []string{""}, Resources: []string{"pods"}}
	in := func(group, resource, namespace string) Resource {
		return Resource{Group: group, Resource: resource, Namespaced: true, Namespace: namespace}
	}
	cluster := func(group, resource string) Resource { return Resource{Group: group, Resource: resource} }
	sub := func(group, resource, subresource string) Resource {
		return Resource{Group: group, Resource: resource, Subresource: subresource, Namespaced: true, Namespace: prodNS}
	}

	tests := map[string]struct {
		match    policyv1alpha1.RuleMatch
		resource Resource
		excluded []string // nil means the default list
		want     bool
	}{
		"exact group":                        {match: groups(appsGroup), resource: in(appsGroup, "deployments", prodNS), want: true},
		"another group":                      {match: groups(appsGroup), resource: in("batch", "jobs", prodNS)},
		"exact group is not a suffix":        {match: groups("upbound.io"), resource: in(s3Group, "buckets", prodNS)},
		"second group in the list":           {match: groups(appsGroup, "batch"), resource: in("batch", "jobs", prodNS), want: true},
		"no groups cover nothing":            {match: groups(), resource: in(appsGroup, "deployments", prodNS)},
		"all groups":                         {match: groups("*"), resource: in(s3Group, "buckets", prodNS), want: true},
		"all groups include core":            {match: groups("*"), resource: in("", "pods", prodNS), want: true},
		"core group":                         {match: groups(""), resource: in("", "pods", prodNS), want: true},
		"core group is only core":            {match: groups(""), resource: in(appsGroup, "deployments", prodNS)},
		"group wildcard, one label":          {match: groups(awsWildcard), resource: in(s3Group, "buckets", prodNS), want: true},
		"group wildcard, several labels":     {match: groups(awsWildcard), resource: in("a.b.aws.m.upbound.io", "x", prodNS), want: true},
		"group wildcard, bare suffix":        {match: groups(awsWildcard), resource: in("aws.m.upbound.io", "x", prodNS)},
		"group wildcard, label boundary":     {match: groups(awsWildcard), resource: in("notaws.m.upbound.io", "x", prodNS)},
		"group wildcard, suffix in middle":   {match: groups(awsWildcard), resource: in(s3Group+".evil.io", "x", prodNS)},
		"group wildcard does not cover core": {match: groups(awsWildcard), resource: in("", "pods", prodNS)},

		"listed resource":   {match: resources("deployments"), resource: in(appsGroup, "deployments", prodNS), want: true},
		"unlisted resource": {match: resources("deployments"), resource: in(appsGroup, "statefulsets", prodNS)},
		"all resources":     {match: resources("*"), resource: in(appsGroup, "statefulsets", prodNS), want: true},

		"scope *, namespaced":          {match: scoped("*"), resource: in(appsGroup, "deployments", prodNS), want: true},
		"scope *, cluster":             {match: scoped("*"), resource: cluster("", "nodes"), want: true},
		"scope Namespaced, namespaced": {match: scoped("Namespaced"), resource: in(appsGroup, "deployments", prodNS), want: true},
		"scope Namespaced, cluster":    {match: scoped("Namespaced"), resource: cluster("", "nodes")},
		"scope Cluster, namespaced":    {match: scoped("Cluster"), resource: in(appsGroup, "deployments", prodNS)},
		"scope Cluster, cluster":       {match: scoped("Cluster"), resource: cluster("", "nodes"), want: true},
		"unknown scope":                {match: scoped("cluster"), resource: cluster("", "nodes")},

		"system namespace":         {match: groups("*"), resource: in(appsGroup, "deployments", systemNamespace)},
		"kube-public":              {match: groups("*"), resource: in("", "configmaps", "kube-public")},
		"kube-node-lease":          {match: groups("*"), resource: in("", "configmaps", "kube-node-lease")},
		"dot-policy's own":         {match: groups("*"), resource: in(appsGroup, "deployments", ownNS)},
		"user emptied the list":    {match: groups("*"), resource: in(appsGroup, "deployments", systemNamespace), excluded: []string{}, want: true},
		"user's list":              {match: groups("*"), resource: in(appsGroup, "deployments", "infra"), excluded: []string{"infra"}},
		"wildcard in user's list":  {match: groups("*"), resource: in(appsGroup, "deployments", "kube-x"), excluded: []string{"kube-*"}},
		"rule excludes":            {match: excluding("legacy"), resource: in(appsGroup, "deployments", "legacy")},
		"rule excludes, other ns":  {match: excluding("legacy"), resource: in(appsGroup, "deployments", "legacy-2"), want: true},
		"rule excludes a wildcard": {match: excluding("sandbox-*"), resource: in(appsGroup, "deployments", "sandbox-joe")},
		"rule adds to the system namespaces": {
			match: excluding("sandbox-*"), resource: in(appsGroup, "deployments", systemNamespace),
		},
		"namespaces ignored for cluster-scoped": {match: excluding("*"), resource: cluster("", "nodes"), want: true},
		"Namespace object named like an excluded one": {
			match:    excluding("sandbox-*"),
			resource: Resource{Resource: namespaces, Namespace: "sandbox-joe"},
			want:     true,
		},

		"Secret":                       {match: groups("*"), resource: in("", "secrets", prodNS)},
		"Secret named explicitly":      {match: policyv1alpha1.RuleMatch{APIGroups: []string{""}, Resources: []string{"secrets"}}, resource: in("", "secrets", prodNS)},
		"secrets in another group":     {match: groups("*"), resource: in("secretsmanager.aws.m.upbound.io", "secrets", prodNS), want: true},
		"core Event":                   {match: groups("*"), resource: in("", "events", prodNS)},
		"events.k8s.io Event":          {match: groups("events.k8s.io"), resource: in("events.k8s.io", "events", prodNS)},
		"Lease":                        {match: groups("*"), resource: in("coordination.k8s.io", "leases", prodNS)},
		"status update":                {match: groups("*"), resource: sub(appsGroup, "deployments", "status"), want: true},
		"status update, exact match":   {match: resources("deployments"), resource: sub(appsGroup, "deployments", "status"), want: true},
		"status update, not covered":   {match: resources("deployments"), resource: sub(appsGroup, "statefulsets", "status")},
		"status of a custom resource":  {match: groups("*"), resource: sub("example.com", "widgets", "status")},
		"finalize":                     {match: groups("*"), resource: Resource{Resource: namespaces, Subresource: "finalize"}, want: true},
		"approval":                     {match: groups("*"), resource: Resource{Group: certificatesGroup, Resource: "certificatesigningrequests", Subresource: "approval"}, want: true},
		"other subresource":            {match: groups("*"), resource: sub(appsGroup, "deployments", "scale")},
		"token request":                {match: groups("*"), resource: sub("", "serviceaccounts", "token")},
		"never covered, no namespaces": {match: groups("*"), resource: in("", "secrets", prodNS), excluded: []string{}},

		"ephemeral containers":                   {match: groups("*"), resource: sub("", "pods", "ephemeralcontainers"), want: true},
		"ephemeral containers, pods listed":      {match: pods, resource: sub("", "pods", "ephemeralcontainers"), want: true},
		"ephemeral containers, pods not covered": {match: resources("*"), resource: sub("", "pods", "ephemeralcontainers")},
		"ephemeral containers, excluded namespace": {
			match: excluding(prodNS), resource: sub("", "pods", "ephemeralcontainers"),
		},
		"Pod resize":               {match: pods, resource: sub("", "pods", "resize"), want: true},
		"Pod status":               {match: pods, resource: sub("", "pods", "status"), want: true},
		"Pod exec":                 {match: pods, resource: sub("", "pods", "exec")},
		"resize of something else": {match: groups("*"), resource: sub("", "services", "resize")},
		"resize of pods in a CRD":  {match: groups("*"), resource: sub("example.com", "pods", "resize")},

		"TokenReview":                  {match: groups("*"), resource: cluster("authentication.k8s.io", "tokenreviews")},
		"TokenReview, group named":     {match: groups("authentication.k8s.io"), resource: cluster("authentication.k8s.io", "tokenreviews")},
		"SubjectAccessReview":          {match: groups("*"), resource: cluster("authorization.k8s.io", "subjectaccessreviews")},
		"RBAC is covered":              {match: groups("*"), resource: cluster("rbac.authorization.k8s.io", "clusterroles"), want: true},
		"Rule":                         {match: groups("*"), resource: cluster("policy.devopstoolkit.ai", "rules")},
		"Rule, group wildcard":         {match: groups("*.devopstoolkit.ai"), resource: cluster("policy.devopstoolkit.ai", "rules")},
		"PolicyReport":                 {match: groups("*"), resource: in("wgpolicyk8s.io", "policyreports", prodNS)},
		"PolicyReport, openreports.io": {match: groups("*"), resource: in("openreports.io", "reports", prodNS)},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			excluded := tt.excluded
			if excluded == nil {
				excluded = DefaultExcludedNamespaces(ownNS)
			}
			if got := Covers(tt.match, tt.resource, excluded); got != tt.want {
				t.Errorf("Covers(%+v, %+v, %q) = %v, want %v", tt.match, tt.resource, excluded, got, tt.want)
			}
		})
	}
}

func TestGlobMatches(t *testing.T) {
	tests := []struct {
		pattern, name string
		want          bool
	}{
		{prodNS, prodNS, true},
		{prodNS, "prod-2", false},
		{"*", "anything", true},
		{"sandbox-*", "sandbox-joe", true},
		{"sandbox-*", "my-sandbox-joe", false},
		{"*-sandbox", "joe-sandbox", true},
		{"*-sandbox", "joe-sandbox-2", false},
		{"team-*-dev", "team-a-dev", true},
		{"team-*-dev", "team-dev", false}, // the two dashes can't be the same one
		{"*a*b*", "xaxbx", true},
		{"*a*b*", "xbxax", false},
		{"a**b", "ab", true},
	}
	for _, tt := range tests {
		if got := globMatches(tt.pattern, tt.name); got != tt.want {
			t.Errorf("globMatches(%q, %q) = %v, want %v", tt.pattern, tt.name, got, tt.want)
		}
	}
}

func TestDefaultExcludedNamespacesWithoutOwn(t *testing.T) {
	// Not knowing the own namespace must not add an empty entry.
	if got := DefaultExcludedNamespaces(""); len(got) != 3 {
		t.Errorf("DefaultExcludedNamespaces(\"\") = %q, want the three kube- namespaces", got)
	}
}
