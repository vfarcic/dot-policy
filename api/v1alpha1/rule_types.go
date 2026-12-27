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
	// AuditMode reports violations without blocking.
	AuditMode RuleMode = "Audit"
	// EnforceMode reports violations and rejects them at admission.
	EnforceMode RuleMode = "Enforce"
)

// JudgeFailureAction says what happens to a manifest that couldn't be judged.
// +kubebuilder:validation:Enum=Admit;Block
type JudgeFailureAction string

const (
	// AdmitOnJudgeFailure admits the manifest, visibly. It is the default.
	AdmitOnJudgeFailure JudgeFailureAction = "Admit"
	// BlockOnJudgeFailure rejects the manifest until it can be judged.
	BlockOnJudgeFailure JudgeFailureAction = "Block"
)

// RuleSpec is a policy written in plain English and the resources it covers.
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
	// subresource (status and scale, for example) except pods/ephemeralcontainers
	// and pods/resize, which are judged as pods. A rule that names nothing but
	// such kinds or groups is rejected.
	// +required
	Match RuleMatch `json:"match"`

	// severity says how much a violation of this rule matters. The rule author
	// sets it, and it is used only for reporting: it never affects admission. It
	// is not the decision model's score, which says how likely a manifest is to
	// comply with the rule.
	// +optional
	// +kubebuilder:default=medium
	Severity Severity `json:"severity,omitempty"`

	// mode is what happens on a violation. Audit reports it without blocking.
	// Enforce also rejects the manifest at admission.
	// +optional
	// +kubebuilder:default=Audit
	Mode RuleMode `json:"mode,omitempty"`

	// thresholdPercent overrides, for this rule, the score a manifest needs from
	// the decision model to be admitted without asking the LLM: 85 means 0.85.
	// Raising it sends more manifests to the LLM. By default the threshold set
	// with the decision model applies. Scores of different models aren't
	// comparable, so review it when the model changes.
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100
	ThresholdPercent *int32 `json:"thresholdPercent,omitempty"`

	// onJudgeFailure is what happens at admission when the decision model or the
	// LLM can't answer, because it is down for example. Admit lets the manifest
	// through with a warning. Block rejects it until it can be judged. It has no
	// effect in Audit mode, which never blocks.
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
	// pods/ephemeralcontainers and pods/resize, and no others are judged. A rule
	// about replica counts therefore doesn't see `kubectl scale`.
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

// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Cluster
// +kubebuilder:printcolumn:name="Mode",type=string,JSONPath=`.spec.mode`
// +kubebuilder:printcolumn:name="Severity",type=string,JSONPath=`.spec.severity`
// +kubebuilder:printcolumn:name="Rule",type=string,JSONPath=`.spec.rule`
// +kubebuilder:printcolumn:name="API Groups",type=string,JSONPath=`.spec.match.apiGroups`
// +kubebuilder:printcolumn:name="Resources",type=string,JSONPath=`.spec.match.resources`,priority=1
// +kubebuilder:printcolumn:name="Scope",type=string,JSONPath=`.spec.match.scope`,priority=1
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
