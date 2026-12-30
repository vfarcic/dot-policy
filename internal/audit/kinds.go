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

package audit

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"unsafe"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utiljson "k8s.io/apimachinery/pkg/util/json"
	"sigs.k8s.io/controller-runtime/pkg/log"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/match"
	"github.com/vfarcic/dot-policy/internal/served"
)

// coversKind reports whether the rule can cover objects of the kind.
func (a *Auditor) coversKind(rule *policyv1alpha1.Rule, k served.Kind) bool {
	return !match.IsMaintainedKind(k.Resource) && match.Covers(rule.Spec.Match, k.In(""), a.config.ExcludedNamespaces)
}

// coversGroup is coversKind for a group whose kinds are unknown.
func (a *Auditor) coversGroup(rule *policyv1alpha1.Rule, group string) bool {
	return slices.ContainsFunc(append([]string{"unknown"}, rule.Spec.Match.Resources...), func(resource string) bool {
		r := schema.GroupResource{Group: group, Resource: resource}
		return a.coversKind(rule, served.Kind{Resource: r}) || a.coversKind(rule, served.Kind{Resource: r, Namespaced: true})
	})
}

// neverAudited returns the kinds the rule covers that audit leaves out: those it names,
// or all of them if it covers nothing else. For a rule that covers everything it is
// enough that docs/audit.md says it.
func (a *Auditor) neverAudited(rule *policyv1alpha1.Rule, kinds []served.Kind) []string {
	var named, all []string
	audited := false
	for _, k := range kinds {
		switch {
		case !match.Covers(rule.Spec.Match, k.In(""), a.config.ExcludedNamespaces):
		case !match.IsMaintainedKind(k.Resource):
			audited = true
		default:
			all = append(all, k.Resource.String())
			if slices.Contains(rule.Spec.Match.Resources, k.Resource.Resource) {
				named = append(named, k.Resource.String())
			}
		}
	}
	if audited {
		return named
	}
	return all
}

// owners knows the objects that Kubernetes creates others for, and what it creates for
// them. Users can write owner references, so a reference counts for nothing unless its
// owner exists and the object is what Kubernetes would create for it.
//
// An object may only be skipped because of an owner that is judged itself, or that is
// skipped because of an owner that is. Otherwise nobody would judge it. Whatever is
// skipped for another reason, such as a ReplicaSet without replicas, must therefore
// describe nothing.
type owners struct {
	lister lister
	kinds  served.Kinds
	// known has the owners of a kind, by hash because there can be very many.
	known map[schema.GroupResource]map[ownerID]description
	// claims are those that owners have templates for.
	claims map[claimID]bool
	// bytes that the owners in a namespace take, about.
	bytes map[string]int
}

// maxOwnerBytes is for the owners in one namespace, because users decide how many there
// are. It is enough for well over 100,000 ordinary Jobs. What is created for the others is
// judged itself.
const maxOwnerBytes = 32 << 20

func newOwners(l lister, kinds served.Kinds) *owners {
	return &owners{
		lister: l, kinds: kinds, known: map[schema.GroupResource]map[ownerID]description{}, claims: map[claimID]bool{},
		bytes: map[string]int{},
	}
}

// of returns the owners of a kind.
func (o *owners) of(ctx context.Context, r schema.GroupResource) map[ownerID]description {
	known, ok := o.known[r]
	if !ok {
		known = o.list(ctx, r)
		o.known[r] = known
	}
	return known
}

// hasRoom reports whether an owner can be remembered, and counts it if so.
func (o *owners) hasRoom(namespace string, d description, claims int) bool {
	// Go's maps keep some space free.
	bytes := 2*int(unsafe.Sizeof(ownerID{})+unsafe.Sizeof(d)+uintptr(claims)*unsafe.Sizeof(claimID{})) + 8*d.pods.Settings()
	if o.bytes[namespace]+bytes > maxOwnerBytes {
		return false
	}
	o.bytes[namespace] += bytes
	return true
}

type (
	ownerID [sha256.Size / 2]byte
	claimID [sha256.Size / 2]byte
)

// description is what an owner says about the objects that are created for it, except
// for claims. The zero value describes nothing.
type description struct {
	pods match.PodTemplate
	// spec is the fingerprint of the ReplicaSet of a Deployment or the Job of a CronJob.
	spec [sha256.Size]byte
}

func newOwnerID(namespace, name, uid string) ownerID {
	sum := sha256.Sum256([]byte(namespace + "/" + name + "/" + uid)) // none of them can have a slash
	return ownerID(sum[:len(ownerID{})])
}

func newClaimID(owner ownerID, name string, spec [sha256.Size]byte) claimID {
	sum := sha256.Sum256(slices.Concat(owner[:], spec[:], []byte(name)))
	return claimID(sum[:len(claimID{})])
}

// describes reports whether the owner exists and the object is what it describes.
// Otherwise judging the owner says nothing about the object.
func (o *owners) describes(ctx context.Context, owner schema.GroupResource, reference metav1.OwnerReference,
	created schema.GroupResource, object *unstructured.Unstructured) bool {
	id := newOwnerID(object.GetNamespace(), reference.Name, string(reference.UID))
	want, ok := o.of(ctx, owner)[id]
	if !ok {
		return false
	}
	spec, _ := object.Object["spec"].(map[string]any)
	switch created.Resource {
	case "pods":
		return want.pods.Describes(owner, object.GetName(), spec)
	case "replicasets":
		// Those of earlier versions of a Deployment differ from it, but nothing runs from
		// them. This isn't because of the owner, so it only counts for one that describes no
		// Pods. It could have been scaled since the owners were read.
		if replicas, ok, _ := unstructured.NestedInt64(spec, "replicas"); ok && replicas == 0 {
			self := newOwnerID(object.GetNamespace(), object.GetName(), string(object.GetUID()))
			if o.of(ctx, created)[self].pods.IsZero() {
				return true
			}
		}
		got, err := match.ReplicaSetFingerprint(spec)
		return err == nil && got == want.spec
	case "jobs":
		got, err := match.JobFingerprint(spec)
		return err == nil && got == want.spec
	case "persistentvolumeclaims":
		name := object.GetName()
		if owner.Resource == "statefulsets" {
			name = strings.TrimRight(name, "0123456789")
		}
		fingerprint, err := match.ClaimFingerprint(spec)
		return err == nil && o.claims[newClaimID(id, name, fingerprint)]
	case "controllerrevisions":
		return true // it only keeps an earlier template, which nothing uses unless its owner does
	}
	return false
}

// ownerObject is what matters of the kinds that can be owners. Only one of the fields of
// the spec is set, except for those of a StatefulSet.
type ownerObject struct {
	Metadata struct{ Namespace, Name, UID string }
	Spec     struct {
		Replicas             *int64
		Template             json.RawMessage
		JobTemplate          struct{ Spec json.RawMessage }
		VolumeClaimTemplates []claimTemplate
		Volumes              []struct {
			Name      string
			Ephemeral struct{ VolumeClaimTemplate claimTemplate }
		}
	}
}

// describe returns what the owner says about the objects that are created for it.
func (o *ownerObject) describe(r schema.GroupResource) (d description, err error) {
	raw := o.Spec.Template
	if len(o.Spec.JobTemplate.Spec) > 0 {
		raw = o.Spec.JobTemplate.Spec
	}
	if len(raw) == 0 { // a Pod
		return d, nil
	}
	var template map[string]any
	if err := utiljson.Unmarshal(raw, &template); err != nil {
		return d, err
	}
	switch r.Resource {
	case "deployments":
		d.spec, err = match.ReplicaSetFingerprint(map[string]any{"template": template})
	case "cronjobs":
		d.spec, err = match.JobFingerprint(template)
	case "replicasets":
		if o.Spec.Replicas != nil && *o.Spec.Replicas == 0 {
			return d, nil // it may be skipped without having been judged
		}
		fallthrough
	default:
		spec, _ := template["spec"].(map[string]any)
		d.pods, err = match.NewPodTemplate(r, spec)
	}
	return d, err
}

type claimTemplate struct {
	Metadata struct{ Name string }
	Spec     json.RawMessage
}

// list reads all owners of a kind once.
func (o *owners) list(ctx context.Context, r schema.GroupResource) map[ownerID]description {
	k, ok := o.kinds.Find(r)
	if !ok {
		return nil
	}
	known := map[ownerID]description{}
	err := o.lister.each(ctx, kindPath(k, ""), nil, func(raw json.RawMessage) error {
		var owner ownerObject
		if err := json.Unmarshal(raw, &owner); err != nil {
			return errors.New("an owner can't be read")
		}
		id := newOwnerID(owner.Metadata.Namespace, owner.Metadata.Name, owner.Metadata.UID)
		description, err := owner.describe(r)
		if err != nil {
			return errors.New("an owner's template can't be read")
		}
		if !o.hasRoom(owner.Metadata.Namespace, description, len(owner.Spec.VolumeClaimTemplates)+len(owner.Spec.Volumes)) {
			return nil
		}
		known[id] = description
		return o.addClaims(id, owner)
	})
	if err != nil {
		log.FromContext(ctx).Error(err, "Could not list owners, judging what was created for them", "resource", r.String())
		return nil
	}
	return known
}

// addClaims remembers which claims Kubernetes creates for an owner.
func (o *owners) addClaims(id ownerID, owner ownerObject) error {
	add := func(name string, template claimTemplate) error {
		var spec map[string]any
		err := utiljson.Unmarshal(template.Spec, &spec)
		var fingerprint [sha256.Size]byte
		if err == nil {
			fingerprint, err = match.ClaimFingerprint(spec)
		}
		if err != nil {
			return errors.New("an owner's claim can't be read")
		}
		o.claims[newClaimID(id, name, fingerprint)] = true
		return nil
	}
	for _, template := range owner.Spec.VolumeClaimTemplates {
		if err := add(template.Metadata.Name+"-"+owner.Metadata.Name+"-", template); err != nil { // then comes a number
			return err
		}
	}
	for _, volume := range owner.Spec.Volumes {
		if template := volume.Ephemeral.VolumeClaimTemplate; len(template.Spec) > 0 {
			if err := add(owner.Metadata.Name+"-"+volume.Name, template); err != nil {
				return err
			}
		}
	}
	return nil
}
