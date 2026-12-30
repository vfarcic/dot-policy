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

// Package rulestatus writes the status of rules. Audit and the webhook both do, at any
// time and from different replicas, and a patch replaces the whole list of conditions.
package rulestatus

import (
	"context"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
)

// Update applies change to the current status and writes it, unless nothing changes. It
// repeats that if somebody else was faster, so change must only touch what the caller is
// responsible for. A rule that was deleted, or created again, is left alone. The client
// must not have a cache.
func Update(ctx context.Context, c client.Client, rule *policyv1alpha1.Rule, change func(*policyv1alpha1.RuleStatus)) error {
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		current := &policyv1alpha1.Rule{}
		if err := c.Get(ctx, client.ObjectKeyFromObject(rule), current); err != nil {
			return client.IgnoreNotFound(err)
		}
		if current.UID != rule.UID {
			return nil
		}
		updated := current.DeepCopy()
		change(&updated.Status)
		if !equality.Semantic.DeepEqual(updated.Status, current.Status) {
			patch := client.MergeFromWithOptions(current, client.MergeFromWithOptimisticLock{})
			if err := c.Status().Patch(ctx, updated, patch); err != nil {
				return client.IgnoreNotFound(err)
			}
		}
		rule.Status = updated.Status
		return nil
	})
}
