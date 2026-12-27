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

// owners knows which objects exist that Kubernetes creates others for. Owner
// references can be written by users, so one that names no existing object counts
// for nothing.
type owners struct {
	lister lister
	kinds  served.Kinds
	// known has the owners of a kind, by hash because there can be very many. The value
	// is what their Pods look like, or zero if they have none.
	known map[schema.GroupResource]map[ownerID]podHash
}

type (
	ownerID [sha256.Size / 2]byte
	podHash [sha256.Size]byte
)

func newOwnerID(namespace, name, uid string) ownerID {
	sum := sha256.Sum256([]byte(namespace + "/" + name + "/" + uid)) // none of them can have a slash
	return ownerID(sum[:len(ownerID{})])
}

// describes reports whether the owner exists and, for a Pod, whether it runs what the
// owner says. Otherwise judging the owner says nothing about the object.
func (o *owners) describes(ctx context.Context, r schema.GroupResource, reference metav1.OwnerReference,
	object *unstructured.Unstructured) bool {
	known, ok := o.known[r]
	if !ok {
		known = o.list(ctx, r)
		o.known[r] = known
	}
	want, ok := known[newOwnerID(object.GetNamespace(), reference.Name, string(reference.UID))]
	if !ok || want == (podHash{}) {
		return ok
	}
	if object.GetKind() != "Pod" {
		return true
	}
	spec, _ := object.Object["spec"].(map[string]any)
	got, err := match.PodFingerprint(object.GetName(), spec)
	return err == nil && got == want
}

// list reads all owners of a kind once.
func (o *owners) list(ctx context.Context, r schema.GroupResource) map[ownerID]podHash {
	k, ok := o.kinds.Find(r)
	if !ok {
		return nil
	}
	known := map[ownerID]podHash{}
	err := o.lister.each(ctx, kindPath(k, ""), nil, func(raw json.RawMessage) error {
		var owner struct {
			Metadata struct{ Namespace, Name, UID string }
			Spec     struct {
				Template struct{ Spec json.RawMessage }
			}
		}
		if err := json.Unmarshal(raw, &owner); err != nil {
			return errors.New("an owner can't be read")
		}
		var hash podHash
		if len(owner.Spec.Template.Spec) > 0 {
			var spec map[string]any
			err := utiljson.Unmarshal(owner.Spec.Template.Spec, &spec)
			if err == nil {
				hash, err = match.PodFingerprint("", spec)
			}
			if err != nil {
				return errors.New("an owner's template can't be read")
			}
		}
		known[newOwnerID(owner.Metadata.Namespace, owner.Metadata.Name, owner.Metadata.UID)] = hash
		return nil
	})
	if err != nil {
		log.FromContext(ctx).Error(err, "Could not list owners, judging what was created for them", "resource", r.String())
		return nil
	}
	return known
}
