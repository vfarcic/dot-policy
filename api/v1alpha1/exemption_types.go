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

// ExemptedResource names one resource in the exemption's namespace.
type ExemptedResource struct {
	// apiGroup is the exact API group, such as "apps". The core group is the empty
	// string (""), which has to be written.
	// +required
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^([a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*)?$`
	APIGroup string `json:"apiGroup"`

	// resource is the lowercase plural name, such as "deployments".
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z]([-a-z0-9]*[a-z0-9])?$`
	Resource string `json:"resource"`

	// name is the exact name of the resource. There are no wildcards.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[^*\s/]+$`
	Name string `json:"name"`
}

// ExemptionSpec says which rules don't apply to which resources, and why.
type ExemptionSpec struct {
	// rules lists the names of the rules that don't apply. There are no wildcards.
	// +required
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=50
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=253
	// +kubebuilder:validation:items:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	Rules []string `json:"rules"`

	// resources lists the exempted resources one by one. They are always in the
	// exemption's own namespace, so cluster-scoped resources can't be exempted. What
	// their controllers create, such as the Pods of a Deployment, isn't exempted,
	// except from rules that cover both: those judge only the owner.
	// +required
	// +listType=map
	// +listMapKey=apiGroup
	// +listMapKey=resource
	// +listMapKey=name
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=100
	Resources []ExemptedResource `json:"resources"`

	// reason says why, for those who review exemptions. It is shown in policy
	// reports.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=1000
	// +kubebuilder:validation:Pattern=`\S`
	Reason string `json:"reason"`

	// expiresAt is when the exemption ends, as in "2027-03-31T00:00:00Z". Without it
	// the exemption is valid until it is deleted.
	// +optional
	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:printcolumn:name="Rules",type=string,JSONPath=`.spec.rules`
// +kubebuilder:printcolumn:name="Resources",type=string,JSONPath=`.spec.resources[*].name`
// +kubebuilder:printcolumn:name="Expires",type=string,JSONPath=`.spec.expiresAt`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.spec.reason`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// Exemption keeps rules from being applied to specific resources in its own
// namespace, at admission and in audits.
type Exemption struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec says which rules don't apply to which resources, and why
	// +required
	Spec ExemptionSpec `json:"spec"`
}

// +kubebuilder:object:root=true

// ExemptionList contains a list of Exemption
type ExemptionList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []Exemption `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &Exemption{}, &ExemptionList{})
		return nil
	})
}
