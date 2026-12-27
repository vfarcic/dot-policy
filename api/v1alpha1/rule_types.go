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

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// MatchScope selects resources by whether they live in a namespace.
// +kubebuilder:validation:Enum="*";Namespaced;Cluster
type MatchScope string

const (
	// AllScopes matches both namespaced and cluster-scoped resources.
	AllScopes MatchScope = "*"
	// NamespacedScope matches namespaced resources only.
	NamespacedScope MatchScope = "Namespaced"
	// ClusterScope matches cluster-scoped resources only.
	ClusterScope MatchScope = "Cluster"
)

// Severity says how much a violation of a rule matters.
// +kubebuilder:validation:Enum=low;medium;high
type Severity string

const (
	// SeverityLow marks violations that matter little.
	SeverityLow Severity = "low"
	// SeverityMedium is the default.
	SeverityMedium Severity = "medium"
	// SeverityHigh marks violations that matter most.
	SeverityHigh Severity = "high"
)

// RuleMode says what happens when a resource violates a rule.
// +kubebuilder:validation:Enum=Audit;Enforce
type RuleMode string

const (
	// AuditMode reports violations and warns about them at admission, without blocking.
	AuditMode RuleMode = "Audit"
	// EnforceMode reports violations and rejects them at admission.
	EnforceMode RuleMode = "Enforce"
)

// JudgeFailureAction says what happens to a manifest that couldn't be judged.
// +kubebuilder:validation:Enum=Admit;Block
type JudgeFailureAction string

const (
	// AdmitOnJudgeFailure admits the manifest with a warning. It is the default.
	AdmitOnJudgeFailure JudgeFailureAction = "Admit"
	// BlockOnJudgeFailure rejects the manifest unless it is judged.
	BlockOnJudgeFailure JudgeFailureAction = "Block"
)

// RuleSpec is a policy written in plain English and the resources it covers.
// +kubebuilder:validation:XValidation:message="onJudgeFailure: Block can't be combined with the API group \"*\", because it could then block what the cluster needs to recover; name the groups",rule="self.onJudgeFailure != 'Block' || !self.match.apiGroups.exists(g, g == '*')"
type RuleSpec struct {
	// rule is the policy in plain English, for example
	// "AWS resources must be created in US regions only."
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=4000
	// +kubebuilder:validation:Pattern=`\S`
	Rule string `json:"rule"`

	// match selects the resources the rule is judged against. Some are never
	// judged, whatever is selected here: Secrets, Events, Leases, everything in
	// the groups authentication.k8s.io, authorization.k8s.io,
	// policy.devopstoolkit.ai, wgpolicyk8s.io and openreports.io, and every
	// subresource (scale and exec, for example) except those whose requests carry
	// the whole object: pods/ephemeralcontainers and pods/resize, and status,
	// finalize and approval of built-in kinds if something other than the status
	// changes. A rule that names nothing but such kinds or groups is rejected.
	// +required
	Match RuleMatch `json:"match"`

	// severity says how much a violation of this rule matters. The rule author
	// sets it, and it is used only for reporting: it never affects admission. It
	// is not the decision model's score, which says how likely a manifest is to
	// comply with the rule.
	// +optional
	// +kubebuilder:default=medium
	Severity Severity `json:"severity,omitempty"`

	// mode is what happens on a violation. Audit reports it, and warns whoever applies
	// the manifest, but never blocks. Enforce rejects the manifest at admission.
	// +optional
	// +kubebuilder:default=Audit
	Mode RuleMode `json:"mode,omitempty"`

	// thresholdPercent overrides, for this rule, the score a manifest needs from
	// the decision model to be admitted without asking the LLM: 85 means 0.85.
	// Raising it sends more manifests to the LLM. If the manager judges without an
	// LLM, every lower score is a violation. By default the threshold set with the
	// decision model applies. Scores of different models aren't
	// comparable, so review it when the model changes.
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100
	ThresholdPercent *int32 `json:"thresholdPercent,omitempty"`

	// onJudgeFailure is what happens at admission to a manifest that couldn't be
	// judged, whatever the reason: a judge is down, or the manifest is too big, for
	// example. Admit lets it through with a warning, so whoever wants to can get around
	// the rule. Block rejects it, also when dot-policy itself is down. It has no effect
	// in Audit mode, which never blocks.
	//
	// Block can't be combined with the API group "*", and it never keeps out what a
	// cluster needs to recover: nodes, RBAC, CRDs, what Kubernetes' own controllers
	// create, and the namespaces of Kubernetes and dot-policy, for example.
	// +optional
	// +kubebuilder:default=Admit
	OnJudgeFailure JudgeFailureAction `json:"onJudgeFailure,omitempty"`
}

// RuleMatch selects resources. A resource has to satisfy every field.
//
// The validation rejects a match that names nothing but what internal/match never
// covers. Change them together.
// +kubebuilder:validation:XValidation:message="rules never cover the kinds or groups named here, so this rule would never apply (Secrets, Events, Leases, authentication.k8s.io, authorization.k8s.io, policy.devopstoolkit.ai, wgpolicyk8s.io and openreports.io are never judged)",rule="!self.apiGroups.all(g, g in ['authentication.k8s.io', 'authorization.k8s.io', 'policy.devopstoolkit.ai', 'wgpolicyk8s.io', 'openreports.io'] || self.resources.all(r, (size(g) == 0 && r in ['secrets', 'events']) || (g == 'events.k8s.io' && r == 'events') || (g == 'coordination.k8s.io' && r == 'leases')))"
type RuleMatch struct {
	// apiGroups the rule covers. Each entry is an exact group ("apps"), a
	// wildcard for every group below a suffix ("*.aws.m.upbound.io"), or "*" for
	// all groups. The core group is the empty string (""). There is no default.
	// +required
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=100
	// +kubebuilder:validation:items:MaxLength=253
	// +kubebuilder:validation:items:Pattern=`^(\*|(\*\.)?[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*)?$`
	APIGroups []string `json:"apiGroups"`

	// resources the rule covers, as lowercase plural names ("deployments"), or
	// "*" for all of them. Subresources can't be listed: "pods" includes
	// pods/ephemeralcontainers and pods/resize, for example. A rule about replica
	// counts doesn't see `kubectl scale`, whose requests don't carry the object.
	// +optional
	// +listType=set
	// +kubebuilder:default={"*"}
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=100
	// +kubebuilder:validation:items:MaxLength=63
	// +kubebuilder:validation:items:Pattern=`^(\*|[a-z]([-a-z0-9]*[a-z0-9])?)$`
	Resources []string `json:"resources,omitempty"`

	// scope limits the rule to Namespaced or Cluster resources. "*" covers both.
	// +optional
	// +kubebuilder:default="*"
	Scope MatchScope `json:"scope,omitempty"`

	// namespaces filters namespaced resources. It doesn't affect cluster-scoped
	// ones. By default all namespaces are covered except system namespaces.
	// +optional
	Namespaces NamespaceMatch `json:"namespaces,omitzero"`
}

// NamespaceMatch filters namespaces.
type NamespaceMatch struct {
	// exclude lists namespaces the rule doesn't cover, in addition to the system
	// namespaces. "*" stands for any number of characters, as in "sandbox-*".
	// Anyone who can create a namespace with a matching name can avoid the rule.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=100
	// +kubebuilder:validation:items:MaxLength=63
	// +kubebuilder:validation:items:Pattern=`^[a-z0-9*]([-a-z0-9*]*[a-z0-9*])?$`
	Exclude []string `json:"exclude,omitempty"`
}

// Condition types and reasons in a Rule's status.
const (
	// ConditionAudited is true when the last audit judged everything the rule
	// covers.
	ConditionAudited = "Audited"

	// ReasonComplete goes with true.
	ReasonComplete = "Complete"
	// ReasonJudgesNotConfigured means that there are no judges, for example because
	// an API key is missing.
	ReasonJudgesNotConfigured = "JudgesNotConfigured"
	// ReasonReportsUnavailable means that results can't be stored, because the CRDs
	// of the policy reports aren't installed or reports can't be written. Without
	// stored results every audit would pay for everything again, so nothing is
	// judged.
	ReasonReportsUnavailable = "ReportsUnavailable"
	// ReasonJudgeFailing means that a judge keeps failing, so audit asks it again
	// only after a while.
	ReasonJudgeFailing = "JudgeFailing"
	// ReasonLimitReached means that the limit on judgments per audit was reached.
	ReasonLimitReached = "LimitReached"
	// ReasonDailyLimitReached means that the limit on judgments per day was reached.
	ReasonDailyLimitReached = "DailyLimitReached"
	// ReasonAuditFailed means that the last audit failed. The numbers in the status are
	// older.
	ReasonAuditFailed = "AuditFailed"
	// ReasonUnfinished goes with the status Unknown. It means that no audit of the
	// current rule has finished, or that the last one never did. The numbers in the
	// status are older.
	ReasonUnfinished = "Unfinished"
	// ReasonKindsNotAudited means that the rule names kinds that are never audited.
	ReasonKindsNotAudited = "KindsNotAudited"
	// ReasonKindsUnreadable means that audit couldn't read some of the kinds.
	ReasonKindsUnreadable = "KindsUnreadable"
	// ReasonNotJudged means that some resources couldn't be judged.
	ReasonNotJudged = "NotJudged"

	// ConditionEnforced is true when violations of a rule in Enforce mode are rejected at
	// admission. Rules in Audit mode don't have it. Its reason can also be
	// ReasonJudgesNotConfigured.
	ConditionEnforced = "Enforced"

	// ReasonActive goes with true.
	ReasonActive = "Active"
	// ReasonActiveWithoutBlocking goes with true, for a rule with onJudgeFailure: Block. It
	// means that the rule is enforced, but blocks nothing while dot-policy is down.
	ReasonActiveWithoutBlocking = "ActiveWithoutBlocking"
	// ReasonActivating goes with the status Unknown. It means that the API servers were told
	// about the rule a moment ago.
	ReasonActivating = "Activating"
	// ReasonWebhookDisabled means that the manager runs without -webhook-configuration.
	ReasonWebhookDisabled = "WebhookDisabled"
	// ReasonConfigurationMissing means that the ValidatingWebhookConfiguration doesn't
	// exist, so nothing is enforced.
	ReasonConfigurationMissing = "ConfigurationMissing"
	// ReasonConfigurationNotUpdated means that the ValidatingWebhookConfiguration couldn't
	// be updated. An older version of the rule may still be enforced.
	ReasonConfigurationNotUpdated = "ConfigurationNotUpdated"
	// ReasonKubernetesTooOld means that webhooks need Kubernetes 1.30 or newer.
	ReasonKubernetesTooOld = "KubernetesTooOld"
	// ReasonGroupsNotServed means that the cluster has none of the rule's API groups.
	ReasonGroupsNotServed = "GroupsNotServed"
)

// RuleStatus is what audit found out, and when admission last had to do without the
// judges. Violations are described in policy reports.
type RuleStatus struct {
	// observedGeneration is the generation of the rule that was audited last.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// conditions has the condition Audited. It is false, with a reason, when
	// something the rule covers wasn't judged, and unknown when no audit has finished
	// since the rule changed or the last one didn't finish. Rules in Enforce mode also
	// have the condition Enforced, which says whether violations are rejected at
	// admission, and if not, why.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// covered counts the resources that the rule covers and audit could read.
	// +optional
	Covered *int32 `json:"covered,omitempty"`

	// violations counts the resources that violate the rule.
	// +optional
	Violations *int32 `json:"violations,omitempty"`

	// notJudged counts the resources that couldn't be judged, because a judge
	// failed or they are too big, for example. They are not known to comply.
	// +optional
	NotJudged *int32 `json:"notJudged,omitempty"`

	// exempted counts the resources that an Exemption exempts from the rule. covered
	// includes them.
	// +optional
	Exempted *int32 `json:"exempted,omitempty"`

	// pending counts the resources that are new or changed and still have to be
	// judged. violations can include some of them, with an older judgment.
	// +optional
	Pending *int32 `json:"pending,omitempty"`

	// lastAuditStarted is when an audit last started. If it is later than
	// lastAuditTime, that audit is still running or never finished.
	// +optional
	LastAuditStarted *metav1.Time `json:"lastAuditStarted,omitempty"`

	// lastAuditTime is when the last audit finished.
	// +optional
	LastAuditTime *metav1.Time `json:"lastAuditTime,omitempty"`

	// lastAdmittedUnjudged is when a resource was last admitted without being judged. An
	// audit follows soon.
	// +optional
	LastAdmittedUnjudged *metav1.Time `json:"lastAdmittedUnjudged,omitempty"`

	// unreadableKinds lists kinds the rule covers that audit couldn't read, or that
	// it names although they are never audited, with the reason. The list ends after 50 of them.
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=51
	UnreadableKinds []string `json:"unreadableKinds,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster
// +kubebuilder:printcolumn:name="Mode",type=string,JSONPath=`.spec.mode`
// +kubebuilder:printcolumn:name="Severity",type=string,JSONPath=`.spec.severity`
// +kubebuilder:printcolumn:name="Violations",type=integer,JSONPath=`.status.violations`
// +kubebuilder:printcolumn:name="Audited",type=string,JSONPath=`.status.conditions[?(@.type=="Audited")].status`
// +kubebuilder:printcolumn:name="Enforced",type=string,JSONPath=`.status.conditions[?(@.type=="Enforced")].status`
// +kubebuilder:printcolumn:name="Rule",type=string,JSONPath=`.spec.rule`
// +kubebuilder:printcolumn:name="API Groups",type=string,JSONPath=`.spec.match.apiGroups`
// +kubebuilder:printcolumn:name="Resources",type=string,JSONPath=`.spec.match.resources`,priority=1
// +kubebuilder:printcolumn:name="Scope",type=string,JSONPath=`.spec.match.scope`,priority=1
// +kubebuilder:printcolumn:name="Not Judged",type=integer,JSONPath=`.status.notJudged`,priority=1
// +kubebuilder:printcolumn:name="Exempted",type=integer,JSONPath=`.status.exempted`,priority=1
// +kubebuilder:printcolumn:name="Pending",type=integer,JSONPath=`.status.pending`,priority=1
// +kubebuilder:printcolumn:name="Last Audit",type=date,JSONPath=`.status.lastAuditTime`,priority=1
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// Rule is a Kubernetes policy written in plain English.
type Rule struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec is the policy and the resources it covers
	// +required
	Spec RuleSpec `json:"spec"`

	// status is written by dot-policy
	// +optional
	Status RuleStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// RuleList contains a list of Rule
type RuleList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []Rule `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &Rule{}, &RuleList{})
		return nil
	})
}
