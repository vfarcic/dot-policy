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
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/match"
)

const (
	// The names of the entries in the webhook configuration. Users see them in
	// messages. rulesEntry has every rule in Enforce mode and admits when dot-policy is
	// down. blockingEntry has those that opted into blocking, once more. Both get the
	// same answer, which the judges are asked for once. warningEntry has the rules in Audit
	// mode, see warn.go.
	rulesEntry    = "rules.policy.devopstoolkit.ai"
	blockingEntry = "blocking-rules.policy.devopstoolkit.ai"
	warningEntry  = "warnings.policy.devopstoolkit.ai"

	// The entries can match the same requests. The second path is there to log, count and
	// warn once.
	rulesPath    = "/validate"
	blockingPath = "/validate-blocking"
	warningPath  = "/validate-warnings"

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
	// current are the entries that the API server has now. isRead is false if that isn't
	// known.
	current []admissionregistrationv1.ValidatingWebhook
	isRead  bool
}

const (
	// maxExpression is below the limit of the API server for an expression, 100,000
	// characters. A longer one would make the whole configuration invalid.
	maxExpression = 90_000
	// maxOperations limits what an entry covers, in bytes. The API server doesn't store
	// objects over 1.5 MiB.
	maxOperations = 256 << 10
)

// webhooks returns the entries of the webhook configuration, without the address and
// the certificate. notBlocking has the names of rules that opted into blocking but don't
// fit into the entry for that. The API server then calls dot-policy only for what the handler may
// have to judge. The handler checks everything again, except that it can't be asked
// when it is down: what must never be blocked then has to be left out here.
func (s scope) webhooks() (entries []admissionregistrationv1.ValidatingWebhook, notBlocking []string) {
	var enforced, blocking, audited []*policyv1alpha1.Rule
	for _, rule := range s.rules {
		if isAudited(rule) {
			audited = append(audited, rule)
		}
		if isEnforced(rule) {
			enforced = append(enforced, rule)
			if blocksOnFailure(rule) {
				blocking = append(blocking, rule)
			}
		}
	}
	if rules := s.operations(enforced); len(rules) > 0 {
		entries = append(entries, s.enforcing(rules))
	}
	// Rules without a group in this cluster would take the place of others.
	blocking = slices.DeleteFunc(blocking, func(rule *policyv1alpha1.Rule) bool { return !s.isServed(rule) })
	covered, blocking, notBlocking := s.coveredByBlocking(blocking)
	if rules := s.operations(blocking); len(rules) > 0 {
		entries = append(entries, s.blocking(rules, covered))
	}
	if rules := s.operations(audited); len(rules) > 0 {
		entries = append(entries, s.warning(rules))
	}
	return entries, notBlocking
}

func (s scope) enforcing(rules []admissionregistrationv1.RuleWithOperations) admissionregistrationv1.ValidatingWebhook {
	return entry(rulesEntry, admissionregistrationv1.Ignore, rules, s.excludedNamespaces,
		condition("not-an-update-by-kubernetes", fmt.Sprintf(
			`!(has(request.userInfo.username) && (request.userInfo.username == %s || request.operation == 'UPDATE' && request.userInfo.username in %s))`,
			quote(match.APIServer), quote(match.KubernetesUsernames()))),
	)
}

// warning never blocks anything, and what Kubernetes writes has nobody who reads warnings.
func (s scope) warning(rules []admissionregistrationv1.RuleWithOperations) admissionregistrationv1.ValidatingWebhook {
	w := entry(warningEntry, admissionregistrationv1.Ignore, rules, s.excludedNamespaces, notByKubernetes())
	w.TimeoutSeconds = new(int32(warnTimeout.Seconds()))
	return w
}

func notByKubernetes() admissionregistrationv1.MatchCondition {
	return condition("not-by-kubernetes", fmt.Sprintf(
		`!(has(request.userInfo.username) && request.userInfo.username in %s)`, quote(match.KubernetesUsernames())))
}

const notExcluded = "not-excluded"

func (s scope) blocking(rules []admissionregistrationv1.RuleWithOperations, covered string) admissionregistrationv1.ValidatingWebhook {
	excluded := slices.Concat(s.excludedNamespaces, match.RecoveryNamespaces(s.ownNamespace))
	return entry(blockingEntry, admissionregistrationv1.Fail, rules, excluded,
		notByKubernetes(),
		condition("not-needed-to-recover", neededToRecover()),
		condition(notExcluded, covered),
	)
}

// inEffect reports whether an entry that the API server has now does for the rule what
// webhooks wants it to do: if it covers the rule and nobody changed it. address returns
// where requests have to be sent. It says nothing about the certificate, except that there
// has to be one.
func (s scope) inEffect(name string, rule *policyv1alpha1.Rule, address func(entry string) admissionregistrationv1.WebhookClientConfig) bool {
	i := slices.IndexFunc(s.current, func(w admissionregistrationv1.ValidatingWebhook) bool { return w.Name == name })
	if i < 0 || len(s.current[i].ClientConfig.CABundle) == 0 {
		return false
	}
	current := s.current[i].DeepCopy()
	wanted := s.enforcing(nil)
	if name == blockingEntry {
		expression := ""
		for _, c := range current.MatchConditions {
			if c.Name == notExcluded {
				expression = c.Expression
			}
		}
		if !strings.Contains(expression, covers(rule.Spec.Match)) {
			return false
		}
		wanted = s.blocking(nil, expression)
	}
	wanted.ClientConfig = address(name)
	covered := current.Rules
	current.Rules, current.ClientConfig.CABundle = nil, nil
	if !equality.Semantic.DeepEqual(*current, wanted) {
		return false
	}
	if s.groups == nil { // what is covered is all that is known
		for _, o := range covered {
			s.groups = append(s.groups, o.APIGroups...)
		}
	}
	operations := s.covered(rule)
	return len(operations) > 0 && !slices.ContainsFunc(operations, func(o admissionregistrationv1.RuleWithOperations) bool {
		return !includes(covered, o)
	})
}

// includes reports whether all that o has is somewhere in covered.
func includes(covered []admissionregistrationv1.RuleWithOperations, o admissionregistrationv1.RuleWithOperations) bool {
	for _, operation := range o.Operations {
		for _, resource := range o.Resources {
			groups := map[string]bool{}
			for _, c := range covered {
				if slices.Contains(c.Operations, operation) && slices.Contains(c.APIVersions, all) &&
					(slices.Contains(c.Resources, resource) || slices.Contains(c.Resources, wildcardOf(resource))) &&
					(*c.Scope == admissionregistrationv1.AllScopes || *c.Scope == *o.Scope) {
					for _, group := range c.APIGroups {
						groups[group] = true
					}
				}
			}
			if slices.ContainsFunc(o.APIGroups, func(group string) bool { return !groups[group] }) {
				return false
			}
		}
	}
	return true
}

func (s scope) isServed(rule *policyv1alpha1.Rule) bool {
	return len(match.ExpandGroups(rule.Spec.Match.APIGroups, s.groups)) > 0
}

func byName(a, b *policyv1alpha1.Rule) int { return strings.Compare(a.Name, b.Name) }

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
// the handler, or to notInAny. The label is set by the API server, and nobody can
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

const inNamespace = "has(request.namespace) && !(request.resource.group == '' && request.resource.resource == 'namespaces')"

// coveredByBlocking returns an expression that is true if at least one of the rules
// covers the request in its namespace. When dot-policy is down, nobody else knows what a
// rule covers and excludes: what the entry lists can be more. Rules that don't fit into
// the expression are returned in left, the others in kept.
func (s scope) coveredByBlocking(rules []*policyv1alpha1.Rule) (expression string, kept []*policyv1alpha1.Rule, left []string) {
	var alternatives []string
	size := 0
	for _, rule := range slices.SortedFunc(slices.Values(rules), byName) {
		alternative := covers(rule.Spec.Match)
		if !slices.Contains(alternatives, alternative) {
			if size+len(alternative) > maxExpression-4096 { // the rest is for the common exclusions
				left = append(left, rule.Name)
				continue
			}
			size += len(alternative) + len(" || ")
			alternatives = append(alternatives, alternative)
		}
		kept = append(kept, rule)
	}
	expression = strings.Join(alternatives, " || ")
	if excluded := notInAny(s.excludedNamespaces); excluded != "" {
		if len(expression)+len(excluded) > maxExpression {
			return "", nil, append(left, names(kept)...)
		}
		expression = excluded + " && (" + expression + ")"
	}
	return expression, kept, left
}

// covers writes match.Covers as an expression, without what the entry says anyway. It
// uses the patterns for groups, because a cluster can have thousands that match one.
func covers(m policyv1alpha1.RuleMatch) string {
	var exact, groups, parts []string
	for _, pattern := range slices.Sorted(slices.Values(m.APIGroups)) {
		if suffix, ok := strings.CutPrefix(pattern, all); !ok {
			exact = append(exact, pattern)
		} else if suffix == "" { // the validation of rules doesn't allow it
			groups = append(groups, "true")
		} else {
			groups = append(groups, fmt.Sprintf("request.resource.group.endsWith(%s)", quote(suffix)))
		}
	}
	if len(exact) > 0 {
		groups = append(groups, "request.resource.group in "+quote(exact))
	}
	parts = append(parts, "("+strings.Join(groups, " || ")+")")
	if len(m.Resources) > 0 && !slices.Contains(m.Resources, all) {
		parts = append(parts, "request.resource.resource in "+quote(slices.Sorted(slices.Values(m.Resources))))
	}
	switch m.Scope {
	case policyv1alpha1.NamespacedScope:
		parts = append(parts, inNamespace)
	case policyv1alpha1.ClusterScope:
		parts = append(parts, "!("+inNamespace+")")
	}
	if excluded := notInAny(m.Namespaces.Exclude); excluded != "" {
		parts = append(parts, excluded)
	}
	return "(" + strings.Join(parts, " && ") + ")"
}

// notInAny is empty if there are no namespaces.
func notInAny(namespaces []string) string {
	if len(namespaces) == 0 {
		return ""
	}
	patterns := make([]string, 0, len(namespaces))
	for _, namespace := range namespaces {
		patterns = append(patterns, strings.ReplaceAll(regexp.QuoteMeta(namespace), `\*`, ".*"))
	}
	slices.Sort(patterns)
	expression := "^(" + strings.Join(slices.Compact(patterns), "|") + ")$"
	return fmt.Sprintf("!(%s && request.namespace.matches(%s))", inNamespace, quote(expression))
}

// operations returns what the rules cover, as the webhook configuration wants it: with
// every group by its name. If that would be too long, it returns more than they cover.
func (s scope) operations(rules []*policyv1alpha1.Rule) []admissionregistrationv1.RuleWithOperations {
	var operations []admissionregistrationv1.RuleWithOperations
	for _, rule := range slices.SortedFunc(slices.Values(rules), byName) {
		operations = append(operations, s.covered(rule)...)
	}
	operations = merge(operations, func(a, b admissionregistrationv1.RuleWithOperations) bool {
		return *a.Scope == *b.Scope && (slices.Equal(a.APIGroups, b.APIGroups) || slices.Equal(a.Resources, b.Resources))
	})
	size := 0
	for _, o := range operations {
		size += o.Size()
	}
	if size > maxOperations {
		operations = merge(operations, func(a, b admissionregistrationv1.RuleWithOperations) bool { return true })
	}
	return operations
}

// merge joins those of the same operations that may be joined, until there are none.
func merge(operations []admissionregistrationv1.RuleWithOperations,
	mayJoin func(a, b admissionregistrationv1.RuleWithOperations) bool) []admissionregistrationv1.RuleWithOperations {
	for {
		var merged []admissionregistrationv1.RuleWithOperations
		for _, o := range operations {
			i := slices.IndexFunc(merged, func(m admissionregistrationv1.RuleWithOperations) bool {
				return slices.Equal(m.Operations, o.Operations) && mayJoin(m, o)
			})
			if i < 0 {
				merged = append(merged, o)
				continue
			}
			m := &merged[i]
			if *m.Scope != *o.Scope {
				m.Scope = new(admissionregistrationv1.AllScopes)
			}
			m.APIGroups = union(m.APIGroups, o.APIGroups)
			m.Resources = withoutCovered(union(m.Resources, o.Resources))
		}
		if len(merged) == len(operations) {
			return merged
		}
		operations = merged
	}
}

func union(a, b []string) []string {
	return slices.Compact(slices.Sorted(slices.Values(slices.Concat(a, b))))
}

// withoutCovered removes the resources that a wildcard includes, which the API server
// doesn't accept next to it.
func withoutCovered(resources []string) []string {
	return slices.DeleteFunc(slices.Clone(resources), func(resource string) bool {
		wildcard := wildcardOf(resource)
		return resource != wildcard && slices.Contains(resources, wildcard)
	})
}

// wildcardOf returns what stands for all resources, or for a subresource of all.
func wildcardOf(resource string) string {
	if _, subresource, ok := strings.Cut(resource, "/"); ok {
		return all + "/" + subresource
	}
	return all
}

// covered returns what one rule covers.
func (s scope) covered(rule *policyv1alpha1.Rule) []admissionregistrationv1.RuleWithOperations {
	groups := match.ExpandGroups(rule.Spec.Match.APIGroups, s.groups)
	if len(groups) == 0 {
		return nil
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
	operations := []admissionregistrationv1.RuleWithOperations{
		covered(groups, resources, admissionregistrationv1.Create, admissionregistrationv1.Update),
	}
	withStatus := slices.DeleteFunc(slices.Clone(groups), func(group string) bool { return !match.StatusCarriesObject(group) })
	if len(withStatus) > 0 {
		status := make([]string, len(resources))
		for i, resource := range resources {
			status[i] = resource + "/" + match.StatusSubresource
		}
		operations = append(operations, covered(withStatus, status, admissionregistrationv1.Update))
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
		operations = append(operations, covered([]string{r.Group}, names, admissionregistrationv1.Update))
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
