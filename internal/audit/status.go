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
	"errors"
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/metrics"
)

// maxUnreadable limits the list in the status. With "*" it can hold every CRD.
const maxUnreadable = 50

// report writes the status of every rule.
func (r *run) report(ctx context.Context) error {
	violations, notJudged := map[string]int32{}, map[string]int32{}
	for _, n := range r.namespaces {
		for _, record := range n.findings {
			for _, f := range record.findings {
				if f.failed() {
					notJudged[f.rule]++
				} else {
					violations[f.rule]++
				}
			}
		}
	}
	metrics.Pending(r.pendingObjects)
	errs := make([]error, 0, len(r.rules))
	for _, rule := range r.rules {
		status := policyv1alpha1.RuleStatus{
			ObservedGeneration: rule.Generation,
			Conditions:         slices.Clone(rule.Status.Conditions),
			Covered:            new(r.covered[rule.Name]),
			Violations:         new(violations[rule.Name]),
			NotJudged:          new(notJudged[rule.Name]),
			Exempted:           new(r.exempted[rule.Name]),
			Pending:            new(r.pending[rule.Name]),
			LastAuditTime:      new(metav1.NewTime(r.now())),
			UnreadableKinds:    r.unreadableKinds(rule),
			// The webhook writes it.
			LastAdmittedUnjudged: rule.Status.LastAdmittedUnjudged,
		}
		reason, message := r.outcome(status)
		errs = append(errs, r.writeStatus(ctx, rule, status, reason, message))
	}
	return errors.Join(errs...)
}

func (r *run) unreadableKinds(rule *policyv1alpha1.Rule) []string {
	var list []string
	for resource, reason := range r.unreadable {
		if k, ok := r.kinds.Find(resource); ok && r.coversKind(rule, k) {
			list = append(list, resource.String()+": "+reason)
		}
	}
	for group := range r.kinds.Failed {
		if r.coversGroup(rule, group) {
			list = append(list, "*."+group+": the API group couldn't be discovered")
		}
	}
	slices.Sort(list)
	if len(list) > maxUnreadable {
		list = append(list[:maxUnreadable], fmt.Sprintf("and %d more", len(list)-maxUnreadable))
	}
	return list
}

// outcome returns the most important reason why the audit of a rule is incomplete.
func (r *run) outcome(status policyv1alpha1.RuleStatus) (reason, message string) {
	message = fmt.Sprintf("%d resources covered, %d violations", *status.Covered, *status.Violations)
	if *status.NotJudged > 0 {
		message += fmt.Sprintf(", %d couldn't be judged", *status.NotJudged)
	}
	if *status.Pending > 0 {
		message += fmt.Sprintf(", %d still have to be judged", *status.Pending)
	}
	if *status.Exempted > 0 {
		message += fmt.Sprintf(", %d exempted", *status.Exempted)
	}
	message += "."
	incomplete := *status.NotJudged > 0 || *status.Pending > 0
	reason = policyv1alpha1.ReasonComplete
	if incomplete {
		reason = policyv1alpha1.ReasonNotJudged
	}
	if len(status.UnreadableKinds) > 0 {
		reason = policyv1alpha1.ReasonKindsUnreadable
		message += " Some kinds couldn't be read, see unreadableKinds."
	}
	if incomplete && r.stopReason == "" && r.unwritable > 0 {
		reason = policyv1alpha1.ReasonReportsUnavailable
		message += fmt.Sprintf(" The policy reports of %d namespaces couldn't be written, see the manager's log.", r.unwritable)
	}
	if incomplete && r.stopReason != "" {
		reason = r.stopReason
		message += " " + strings.ToUpper(r.stopMessage[:1]) + r.stopMessage[1:] + "."
	}
	return reason, message
}

// refuse says in every rule's status why there was no audit. What the last one found
// stays.
func (a *Auditor) refuse(ctx context.Context, rules []*policyv1alpha1.Rule, reason, message string) error {
	errs := make([]error, 0, len(rules))
	for _, rule := range rules {
		errs = append(errs, a.writeStatus(ctx, rule, *rule.Status.DeepCopy(), reason,
			"Not audited: "+message+"."))
	}
	return errors.Join(errs...)
}

func (a *Auditor) writeStatus(ctx context.Context, rule *policyv1alpha1.Rule, status policyv1alpha1.RuleStatus,
	reason, message string) error {
	const maxMessage = 32768 // of a condition, in characters
	if len(message) > maxMessage {
		message = strings.ToValidUTF8(message[:maxMessage], "")
	}
	condition := metav1.Condition{
		Type: policyv1alpha1.ConditionAudited, Status: metav1.ConditionFalse, Reason: reason, Message: message,
		ObservedGeneration: rule.Generation,
	}
	if reason == policyv1alpha1.ReasonComplete {
		condition.Status = metav1.ConditionTrue
	}
	meta.SetStatusCondition(&status.Conditions, condition)
	if equality.Semantic.DeepEqual(status, rule.Status) {
		return nil
	}
	updated := rule.DeepCopy()
	updated.Status = status
	return client.IgnoreNotFound(a.client.Status().Patch(ctx, updated, client.MergeFrom(rule)))
}
