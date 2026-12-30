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
	"maps"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/log"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/metrics"
	"github.com/vfarcic/dot-policy/internal/rulestatus"
)

// maxUnreadable limits the list in the status. With "*" it can hold every CRD.
const maxUnreadable = 50

const neverAuditedSuffix = ": never audited"

// begin records in every rule's status that an audit started. If it never finishes,
// because the manager is killed for example, the next one notices, and the status no
// longer looks as if it were current. The same goes for a rule that changed.
func (a *Auditor) begin(ctx context.Context, rules []*policyv1alpha1.Rule, started time.Time) {
	for _, rule := range rules {
		status := *rule.Status.DeepCopy()
		previous := status.LastAuditStarted
		unfinished := previous != nil && (status.LastAuditTime == nil || status.LastAuditTime.Before(previous))
		status.LastAuditStarted = new(metav1.NewTime(started))
		condition := meta.FindStatusCondition(status.Conditions, policyv1alpha1.ConditionAudited)
		if condition == nil || condition.ObservedGeneration != rule.Generation || unfinished && condition.Status == metav1.ConditionTrue {
			message := "The rule is being audited for the first time."
			if status.LastAuditTime != nil {
				message = "The rule changed since the last audit that finished. The numbers are from before."
			}
			if unfinished {
				message = fmt.Sprintf("The audit that started at %s didn't finish. The numbers are from before.",
					previous.UTC().Format(time.RFC3339))
			}
			meta.SetStatusCondition(&status.Conditions, metav1.Condition{
				Type: policyv1alpha1.ConditionAudited, Status: metav1.ConditionUnknown, Reason: policyv1alpha1.ReasonUnfinished,
				Message: message, ObservedGeneration: rule.Generation,
			})
		}
		if err := a.patchStatus(ctx, rule, status); err != nil && ctx.Err() == nil {
			log.FromContext(ctx).Error(err, "Could not write the status of a rule", "rule", rule.Name)
		}
	}
}

// report writes the status of every rule.
func (r *run) report(ctx context.Context) error {
	violations, notJudged := map[string]int32{}, maps.Clone(r.unlisted)
	for _, n := range r.namespaces {
		for _, record := range n.findings {
			for _, f := range record.findings {
				if !f.isError() {
					violations[f.rule]++
				}
				if f.unanswered() { // also about an old violation
					notJudged[f.rule]++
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
			LastAuditStarted:   rule.Status.LastAuditStarted,
			LastAuditTime:      new(metav1.NewTime(r.now())),
			UnreadableKinds:    r.unreadableKinds(rule),
			// The webhook writes it.
			LastAdmittedUnjudged: rule.Status.LastAdmittedUnjudged,
		}
		reason, message := r.outcome(rule.Name, status)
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
	for _, resource := range r.neverAudited(rule, r.kinds.Kinds) {
		list = append(list, resource+neverAuditedSuffix)
	}
	slices.Sort(list)
	if len(list) > maxUnreadable {
		list = append(list[:maxUnreadable], fmt.Sprintf("and %d more", len(list)-maxUnreadable))
	}
	return list
}

// outcome returns the most important reason why the audit of a rule is incomplete.
func (r *run) outcome(rule string, status policyv1alpha1.RuleStatus) (reason, message string) {
	message = fmt.Sprintf("%d resources covered, %d violations", *status.Covered, *status.Violations)
	if *status.NotJudged > 0 {
		message += fmt.Sprintf(", %d couldn't be judged", *status.NotJudged)
		if unlisted := r.unlisted[rule]; unlisted > 0 {
			message += fmt.Sprintf(" (%d of them aren't in the reports)", unlisted)
		}
	}
	if *status.Pending > 0 {
		message += fmt.Sprintf(", %d still have to be judged", *status.Pending)
	}
	if *status.Exempted > 0 {
		message += fmt.Sprintf(", %d exempted", *status.Exempted)
		if unlisted := r.unlistedExempt[rule]; unlisted > 0 {
			message += fmt.Sprintf(" (%d of them aren't in the reports)", unlisted)
		}
	}
	message += "."
	incomplete := *status.NotJudged > 0 || *status.Pending > 0
	reason = policyv1alpha1.ReasonComplete
	if incomplete {
		reason = policyv1alpha1.ReasonNotJudged
	}
	isNeverAudited := func(kind string) bool { return strings.HasSuffix(kind, neverAuditedSuffix) }
	if slices.ContainsFunc(status.UnreadableKinds, isNeverAudited) {
		if !incomplete {
			reason = policyv1alpha1.ReasonKindsNotAudited
		}
		message += " Some kinds that the rule names are never audited, see unreadableKinds."
	}
	if slices.ContainsFunc(status.UnreadableKinds, func(kind string) bool { return !isNeverAudited(kind) }) {
		reason = policyv1alpha1.ReasonKindsUnreadable
		message += " Some kinds couldn't be read, see unreadableKinds."
	}
	// A general stop because of the reports says the same.
	unwritten := incomplete && r.stopReason != policyv1alpha1.ReasonReportsUnavailable || r.hasUnwritten(rule)
	if unwritable := r.unwritable(); unwritable > 0 && unwritten {
		reason = policyv1alpha1.ReasonReportsUnavailable
		message += fmt.Sprintf(" The policy reports of %d namespaces are full or couldn't be written, see the manager's log.", unwritable)
	}
	if incomplete && r.stopReason != "" {
		reason = r.stopReason
		message += " " + strings.ToUpper(r.stopMessage[:1]) + r.stopMessage[1:] + "."
	}
	return reason, message
}

// hasUnwritten reports whether a violation of the rule may be missing in the reports.
func (r *run) hasUnwritten(rule string) bool {
	for _, n := range r.namespaces {
		if n.unwritable == nil {
			continue
		}
		for _, record := range n.findings {
			if slices.ContainsFunc(record.findings, func(f finding) bool { return f.rule == rule }) {
				return true
			}
		}
	}
	return false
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
	return a.patchStatus(ctx, rule, status)
}

// patchStatus writes what audit knows. The rest of the status is the webhook's.
func (a *Auditor) patchStatus(ctx context.Context, rule *policyv1alpha1.Rule, status policyv1alpha1.RuleStatus) error {
	if equality.Semantic.DeepEqual(status, rule.Status) {
		return nil
	}
	audited := meta.FindStatusCondition(status.Conditions, policyv1alpha1.ConditionAudited)
	return rulestatus.Update(ctx, a.client, rule, func(current *policyv1alpha1.RuleStatus) {
		conditions, unjudged := current.Conditions, current.LastAdmittedUnjudged
		*current = *status.DeepCopy()
		current.Conditions, current.LastAdmittedUnjudged = conditions, unjudged
		if audited != nil {
			meta.SetStatusCondition(&current.Conditions, *audited)
		}
	})
}
