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
// enough that the README says it.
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
type owners struct {
	lister lister
	kinds  served.Kinds
	// known has the owners of a kind, by hash because there can be very many. The value is
	// what the Pods of its template look like, or zero if it has none.
	known map[schema.GroupResource]map[ownerID]podHash
	// claims are those that owners have templates for.
	claims map[claimID]bool
}

type (
	ownerID [sha256.Size / 2]byte
	claimID [sha256.Size / 2]byte
	podHash [sha256.Size]byte
)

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
	known, ok := o.known[owner]
	if !ok {
		known = o.list(ctx, owner)
		o.known[owner] = known
	}
	id := newOwnerID(object.GetNamespace(), reference.Name, string(reference.UID))
	want, ok := known[id]
	if !ok {
		return false
	}
	spec, _ := object.Object["spec"].(map[string]any)
	switch created.Resource {
	case "pods":
		got, err := match.PodFingerprint(owner, object.GetName(), spec)
		return err == nil && got == want
	case "replicasets":
		// Those of earlier versions of a Deployment differ from it, but have no Pods.
		if replicas, ok, _ := unstructured.NestedInt64(spec, "replicas"); ok && replicas == 0 {
			return true
		}
		return podsOf(owner, spec) == want
	case "jobs":
		return podsOf(owner, spec) == want
	case "persistentvolumeclaims":
		name := object.GetName()
		if owner.Resource == "statefulsets" {
			name = strings.TrimRight(name, "0123456789")
		}
		fingerprint, err := match.ClaimFingerprint(spec)
		return err == nil && o.claims[newClaimID(id, name, fingerprint)]
	case "resourceclaims":
		return o.claims[newClaimID(id, object.GetName(), [sha256.Size]byte{})]
	case "controllerrevisions":
		return true // it only keeps an earlier template, which nothing uses unless its owner does
	}
	return false
}

// podsOf returns what the Pods of a template look like. It is never what an owner
// describes if there is no template.
func podsOf(owner schema.GroupResource, spec map[string]any) podHash {
	template, ok, err := unstructured.NestedMap(spec, "template", "spec")
	if !ok || err != nil {
		return podHash{1}
	}
	hash, err := match.PodFingerprint(owner, "", template)
	if err != nil {
		return podHash{1}
	}
	return hash
}

// ownerObject is what matters of the kinds that can be owners. Only one of the fields of
// the spec is set, except for those of a StatefulSet.
type ownerObject struct {
	Metadata struct{ Namespace, Name, UID string }
	Spec     struct {
		Template    podTemplate
		JobTemplate struct {
			Spec struct{ Template podTemplate }
		}
		VolumeClaimTemplates []claimTemplate
		Volumes              []struct {
			Name      string
			Ephemeral struct{ VolumeClaimTemplate claimTemplate }
		}
	}
	Status struct {
		ResourceClaimStatuses []struct{ ResourceClaimName string }
	}
}

type podTemplate struct{ Spec json.RawMessage }

type claimTemplate struct {
	Metadata struct{ Name string }
	Spec     json.RawMessage
}

// list reads all owners of a kind once.
func (o *owners) list(ctx context.Context, r schema.GroupResource) map[ownerID]podHash {
	k, ok := o.kinds.Find(r)
	if !ok {
		return nil
	}
	known := map[ownerID]podHash{}
	err := o.lister.each(ctx, kindPath(k, ""), nil, func(raw json.RawMessage) error {
		var owner ownerObject
		if err := json.Unmarshal(raw, &owner); err != nil {
			return errors.New("an owner can't be read")
		}
		id := newOwnerID(owner.Metadata.Namespace, owner.Metadata.Name, owner.Metadata.UID)
		var hash podHash
		for _, template := range []podTemplate{owner.Spec.Template, owner.Spec.JobTemplate.Spec.Template} {
			if len(template.Spec) == 0 {
				continue
			}
			var spec map[string]any
			err := utiljson.Unmarshal(template.Spec, &spec)
			if err == nil {
				hash, err = match.PodFingerprint(r, "", spec)
			}
			if err != nil {
				return errors.New("an owner's template can't be read")
			}
		}
		known[id] = hash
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
	for _, claim := range owner.Status.ResourceClaimStatuses {
		o.claims[newClaimID(id, claim.ResourceClaimName, [sha256.Size]byte{})] = true
	}
	return nil
}
