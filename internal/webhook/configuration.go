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

package webhook

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/match"
)

const (
	// The names of the entries in the webhook configuration. Users see them in
	// messages. rulesEntry has every rule in Enforce mode and admits when dot-policy is
	// down. blockingEntry has those that opted into blocking, once more. Both get the
	// same answer, which the judges are asked for once.
	rulesEntry    = "rules.policy.devopstoolkit.ai"
	blockingEntry = "blocking-rules.policy.devopstoolkit.ai"

	// Both entries match the same requests. The second path is there to log, count and
	// warn once.
	rulesPath    = "/validate"
	blockingPath = "/validate-blocking"

	namespaceLabel = "kubernetes.io/metadata.name"

	crdGroup    = "apiextensions.k8s.io"
	crdResource = "customresourcedefinitions"

	all = "*"
)

// scope is what the webhook configuration depends on, besides the certificate.
type scope struct {
	rules []*policyv1alpha1.Rule
	// groups are the API groups of the cluster.
	groups []string
	// excludedNamespaces may contain wildcards.
	excludedNamespaces []string
	ownNamespace       string
}

// webhooks returns the entries of the webhook configuration, without the address and
// the certificate. The API server then calls dot-policy only for what the handler may
// have to judge. The handler checks everything again, except that it can't be asked
// when it is down: what must never be blocked then has to be left out here.
func (s scope) webhooks() []admissionregistrationv1.ValidatingWebhook {
	var enforced, blocking []*policyv1alpha1.Rule
	for _, rule := range s.rules {
		if isEnforced(rule) {
			enforced = append(enforced, rule)
			if blocksOnFailure(rule) {
				blocking = append(blocking, rule)
			}
		}
	}
	var entries []admissionregistrationv1.ValidatingWebhook
	if rules := s.operations(enforced); len(rules) > 0 {
		entries = append(entries, entry(rulesEntry, admissionregistrationv1.Ignore, rules, s.excludedNamespaces,
			condition("not-an-update-by-kubernetes", fmt.Sprintf(
				`!(has(request.userInfo.username) && (request.userInfo.username == %s || request.operation == 'UPDATE' && request.userInfo.username in %s))`,
				quote(match.APIServer), quote(match.KubernetesUsernames()))),
		))
	}
	if rules := s.operations(blocking); len(rules) > 0 {
		excluded := slices.Concat(s.excludedNamespaces, match.RecoveryNamespaces(s.ownNamespace))
		entries = append(entries, entry(blockingEntry, admissionregistrationv1.Fail, rules, excluded,
			condition("not-by-kubernetes", fmt.Sprintf(
				`!(has(request.userInfo.username) && request.userInfo.username in %s)`, quote(match.KubernetesUsernames()))),
			condition("not-needed-to-recover", neededToRecover()),
			condition("not-excluded", s.notExcluded(blocking)),
		))
	}
	return entries
}

func entry(name string, onFailure admissionregistrationv1.FailurePolicyType, rules []admissionregistrationv1.RuleWithOperations,
	excludedNamespaces []string, conditions ...admissionregistrationv1.MatchCondition) admissionregistrationv1.ValidatingWebhook {
	return admissionregistrationv1.ValidatingWebhook{
		Name: name, Rules: rules, FailurePolicy: &onFailure,
		// Everything that has a default is set, so that the result can be compared with
		// what the API server returns.
		MatchPolicy:             new(admissionregistrationv1.Equivalent),
		NamespaceSelector:       notIn(excludedNamespaces),
		ObjectSelector:          &metav1.LabelSelector{},
		SideEffects:             new(admissionregistrationv1.SideEffectClassNoneOnDryRun),
		TimeoutSeconds:          new(int32(timeout.Seconds())),
		AdmissionReviewVersions: []string{"v1"},
		MatchConditions: append([]admissionregistrationv1.MatchCondition{
			condition("can-be-covered", canBeCovered()),
			condition("not-own-crd", fmt.Sprintf(`!(request.resource.group == %s && request.resource.resource == %s && request.name.endsWith(%s))`,
				quote(crdGroup), quote(crdResource), quote(ownCRDSuffix))),
			condition("changes-more-than-the-status", changesMetadata()),
		}, conditions...),
	}
}

func condition(name, expression string) admissionregistrationv1.MatchCondition {
	return admissionregistrationv1.MatchCondition{Name: name, Expression: expression}
}

// quote writes a string or a list of strings in CEL, which reads JSON.
func quote(value any) string {
	data, err := json.Marshal(value)
	if err != nil { // can't happen for strings
		panic(err)
	}
	return string(data)
}

// notIn selects all namespaces except those listed. Names with wildcards are left to
// the handler, or to notExcluded. The label is set by the API server, and nobody can
// change it. For a Namespace object, its own labels count.
func notIn(excluded []string) *metav1.LabelSelector {
	var exact []string
	for _, namespace := range excluded {
		if !strings.Contains(namespace, all) {
			exact = append(exact, namespace)
		}
	}
	if len(exact) == 0 {
		return &metav1.LabelSelector{}
	}
	slices.Sort(exact)
	return &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
		{Key: namespaceLabel, Operator: metav1.LabelSelectorOpNotIn, Values: slices.Compact(exact)},
	}}
}

// canBeCovered leaves out the resources no rule can cover, which "*" includes. Groups
// no rule can cover are never listed.
func canBeCovered() string {
	var never []string
	for _, r := range match.Never {
		if r.Resource != all {
			never = append(never, fmt.Sprintf("request.resource.group == %s && request.resource.resource == %s", quote(r.Group), quote(r.Resource)))
		}
	}
	return "!(" + strings.Join(never, " || ") + ")"
}

// changesMetadata keeps the API server from calling dot-policy whenever a controller
// writes a status: only for the few such requests that also change metadata.
func changesMetadata() string {
	subresources := []string{match.StatusSubresource}
	for r, names := range match.Subresources {
		if r.Resource != "pods" { // those change the spec
			subresources = append(subresources, names...)
		}
	}
	slices.Sort(subresources)
	changes := make([]string, 0, 4)
	for _, field := range []string{"labels", "annotations", "finalizers", "ownerReferences"} {
		changes = append(changes, fmt.Sprintf(
			"has(object.metadata.%[1]s) != has(oldObject.metadata.%[1]s) || has(object.metadata.%[1]s) && object.metadata.%[1]s != oldObject.metadata.%[1]s", field))
	}
	return fmt.Sprintf("!(has(request.subResource) && request.subResource in %s) || %s", quote(subresources), strings.Join(changes, " || "))
}

func neededToRecover() string {
	conditions := make([]string, 0, len(match.RecoverySuffixes)+2)
	conditions = append(conditions,
		"request.resource.group in "+quote(match.RecoveryGroups),
		"request.resource.group == '' && request.resource.resource in "+quote(match.RecoveryResources),
	)
	for _, suffix := range match.RecoverySuffixes {
		conditions = append(conditions, fmt.Sprintf("request.resource.group.endsWith(%s)", quote(suffix)))
	}
	return "!(" + strings.Join(conditions, " || ") + ")"
}

// notExcluded is true if at least one of the rules covers the request in its
// namespace. When dot-policy is down, nobody else knows what a rule excludes.
func (s scope) notExcluded(rules []*policyv1alpha1.Rule) string {
	alternatives := make([]string, 0, len(rules))
	for _, rule := range rules {
		m := rule.Spec.Match
		parts := []string{"request.resource.group in " + quote(match.ExpandGroups(m.APIGroups, s.groups))}
		if len(m.Resources) > 0 && !slices.Contains(m.Resources, all) {
			parts = append(parts, "request.resource.resource in "+quote(m.Resources))
		}
		const inNamespace = "has(request.namespace) && !(request.resource.group == '' && request.resource.resource == 'namespaces')"
		switch m.Scope {
		case policyv1alpha1.NamespacedScope:
			parts = append(parts, inNamespace)
		case policyv1alpha1.ClusterScope:
			parts = append(parts, "!("+inNamespace+")")
		}
		excluded := slices.Concat(s.excludedNamespaces, m.Namespaces.Exclude)
		patterns := make([]string, 0, len(excluded))
		for _, namespace := range excluded {
			patterns = append(patterns, strings.ReplaceAll(regexp.QuoteMeta(namespace), `\*`, ".*"))
		}
		if len(patterns) > 0 {
			slices.Sort(patterns)
			expression := "^(" + strings.Join(slices.Compact(patterns), "|") + ")$"
			parts = append(parts, fmt.Sprintf("!(%s && request.namespace.matches(%s))", inNamespace, quote(expression)))
		}
		alternatives = append(alternatives, "("+strings.Join(parts, " && ")+")")
	}
	return strings.Join(alternatives, " || ")
}

// operations returns what the rules cover, as the webhook configuration wants it:
// with every group by its name.
func (s scope) operations(rules []*policyv1alpha1.Rule) []admissionregistrationv1.RuleWithOperations {
	var operations []admissionregistrationv1.RuleWithOperations
	add := func(o admissionregistrationv1.RuleWithOperations) {
		if !slices.ContainsFunc(operations, func(other admissionregistrationv1.RuleWithOperations) bool { return equal(o, other) }) {
			operations = append(operations, o)
		}
	}
	rules = slices.Clone(rules)
	slices.SortFunc(rules, func(a, b *policyv1alpha1.Rule) int { return strings.Compare(a.Name, b.Name) })
	for _, rule := range rules {
		groups := match.ExpandGroups(rule.Spec.Match.APIGroups, s.groups)
		if len(groups) == 0 {
			continue
		}
		resources := slices.Sorted(slices.Values(rule.Spec.Match.Resources))
		if len(resources) == 0 || slices.Contains(resources, all) {
			resources = []string{all}
		}
		within := admissionregistrationv1.AllScopes
		if rule.Spec.Match.Scope != "" {
			within = admissionregistrationv1.ScopeType(rule.Spec.Match.Scope)
		}
		covered := func(groups, resources []string, on ...admissionregistrationv1.OperationType) admissionregistrationv1.RuleWithOperations {
			return admissionregistrationv1.RuleWithOperations{
				Operations: on, APIGroups: groups, APIVersions: []string{all}, Resources: resources, Scope: &within,
			}
		}
		add(covered(groups, resources, admissionregistrationv1.Create, admissionregistrationv1.Update))

		withStatus := slices.DeleteFunc(slices.Clone(groups), func(group string) bool { return !match.StatusCarriesObject(group) })
		if len(withStatus) > 0 {
			status := make([]string, len(resources))
			for i, resource := range resources {
				status[i] = resource + "/" + match.StatusSubresource
			}
			add(covered(withStatus, status, admissionregistrationv1.Update))
		}
		// "*" doesn't include subresources.
		for _, r := range slices.SortedFunc(subresourceOwners(), compareResources) {
			if !slices.Contains(groups, r.Group) || resources[0] != all && !slices.Contains(resources, r.Resource) {
				continue
			}
			var names []string
			for _, subresource := range match.Subresources[r] {
				names = append(names, r.Resource+"/"+subresource)
			}
			add(covered([]string{r.Group}, names, admissionregistrationv1.Update))
		}
	}
	return operations
}

func subresourceOwners() func(func(schema.GroupResource) bool) {
	return func(yield func(schema.GroupResource) bool) {
		for r := range match.Subresources {
			if !yield(r) {
				return
			}
		}
	}
}

func compareResources(a, b schema.GroupResource) int { return strings.Compare(a.String(), b.String()) }

func equal(a, b admissionregistrationv1.RuleWithOperations) bool {
	return *a.Scope == *b.Scope && slices.Equal(a.Operations, b.Operations) && slices.Equal(a.APIGroups, b.APIGroups) &&
		slices.Equal(a.Resources, b.Resources)
}
