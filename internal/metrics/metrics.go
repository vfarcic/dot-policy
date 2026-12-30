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

// Package metrics counts what the judges, audit and the webhook do. No label holds the name of a
// rule, a resource or a namespace, so the number of series is bounded.
package metrics

import (
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/vfarcic/dot-policy/internal/judge"
)

const (
	componentLabel = "component"
	decisionLabel  = "decision"
	outcomeLabel   = "outcome"
	reasonLabel    = "reason"
	resultLabel    = "result"
)

var (
	judgments = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "dot_policy_judgments_total",
		Help: "Verdicts, one per rule and judged resource, by outcome. Remembered ones don't count.",
	}, []string{outcomeLabel})
	requests = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "dot_policy_judge_request_duration_seconds",
		Help:    "Duration of requests to the judges, by judge and result (answered or failed).",
		Buckets: []float64{.1, .25, .5, 1, 2.5, 5, 10, 20, 40},
	}, []string{componentLabel, resultLabel})
	failures = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "dot_policy_judge_failures_total",
		Help: "Verdicts that couldn't be reached, one per rule and resource, by component and reason.",
	}, []string{componentLabel, reasonLabel})
	overturns = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "dot_policy_overturns_total",
		Help: "Low scores of the decision model that the LLM found to be wrong.",
	})
	audits = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "dot_policy_audit_duration_seconds",
		Help:    "Duration of audits, by result (finished, interrupted or failed).",
		Buckets: []float64{1, 5, 15, 60, 300, 900, 1800, 3600},
	}, []string{resultLabel})
	admissions = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "dot_policy_admission_duration_seconds",
		Help:    "Duration of admission requests, by decision (admitted or denied) and reason.",
		Buckets: []float64{.005, .025, .1, .25, .5, 1, 2.5, 5, 10, 20, 30},
	}, []string{decisionLabel, reasonLabel})
	warnings = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "dot_policy_admission_warning_requests_total",
		Help: "Requests that were looked at for a warning because of rules in Audit mode, by reason. Violated means that there was one.",
	}, []string{reasonLabel})
	certificateExpiry = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "dot_policy_webhook_certificate_expiry_timestamp_seconds",
		Help: "When the certificate the webhook serves expires. Only set if dot-policy makes its own certificates.",
	})
	notEnforced = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "dot_policy_rules_not_enforced",
		Help: "Rules in Enforce mode that aren't enforced as they should be, by the reason in their condition Enforced. " +
			"Only the leader reports it.",
	}, []string{reasonLabel})
	lastAudit = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "dot_policy_audit_last_finished_timestamp_seconds",
		Help: "When the last audit finished. 0 if none did since the manager started.",
	})
	dailyJudgments = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "dot_policy_audit_daily_judgments",
		Help: "Judgments by audits that count towards the daily limit, as of the last audit.",
	})
	dailyLimit = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "dot_policy_audit_daily_judgments_limit",
		Help: "The daily limit on judgments by audits. 0 before the first audit.",
	})
	pending = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "dot_policy_audit_pending_resources",
		Help: "Resources the last finished audit left to judge, because of the limit or a failing judge for example.",
	})
)

func init() {
	metrics.Registry.MustRegister(judgments, requests, failures, overturns, audits, pending, admissions, warnings, certificateExpiry, notEnforced,
		lastAudit, dailyJudgments, dailyLimit)
}

// Hooks returns the engine's hooks.
func Hooks() judge.Hooks {
	return judge.Hooks{
		Called: func(c judge.Call) {
			result := "answered"
			if c.Err != nil {
				result = "failed"
			}
			requests.WithLabelValues(component(c.Component), result).Observe(c.Duration.Seconds())
		},
		Failed: func(_ string, _ judge.Resource, f judge.Failure) {
			failures.WithLabelValues(component(f.Component), string(f.Reason)).Inc()
		},
		Overturned: func(judge.Overturn) { overturns.Inc() },
	}
}

func component(c judge.Component) string {
	return strings.ToLower(strings.ReplaceAll(string(c), " ", "_"))
}

// Judged counts the verdicts of one judgment.
func Judged(verdicts []judge.Verdict) {
	for _, v := range verdicts {
		judgments.WithLabelValues(string(v.Outcome)).Inc()
	}
}

// AuditResult says how an audit ended.
type AuditResult string

const (
	// AuditFinished means that it looked at everything it could read.
	AuditFinished AuditResult = "finished"
	// AuditInterrupted means that the rules changed or the manager stopped.
	AuditInterrupted AuditResult = "interrupted"
	// AuditFailed means that it couldn't work, because the API server failed for
	// example.
	AuditFailed AuditResult = "failed"
)

// Audited records an audit and when it ended.
func Audited(result AuditResult, ended time.Time, duration time.Duration) {
	audits.WithLabelValues(string(result)).Observe(duration.Seconds())
	if result == AuditFinished {
		lastAudit.Set(float64(ended.Unix()))
	}
}

// DailyJudgments records how much of the daily limit is used.
func DailyJudgments(used, limit int) {
	dailyJudgments.Set(float64(used))
	dailyLimit.Set(float64(limit))
}

// Pending records how many resources a finished audit left to judge.
func Pending(resources int) { pending.Set(float64(resources)) }

// AdmissionReason says why a request was admitted or denied.
type AdmissionReason string

const (
	// AdmissionComplies means that the manifest was judged to comply.
	AdmissionComplies AdmissionReason = "Complies"
	// AdmissionNotCovered means that no rule in Enforce mode covers it.
	AdmissionNotCovered AdmissionReason = "NotCovered"
	// AdmissionUnchanged means that nothing a rule can be about changed.
	AdmissionUnchanged AdmissionReason = "Unchanged"
	// AdmissionDeleting means that only finalizers of an object that is being deleted
	// were removed.
	AdmissionDeleting AdmissionReason = "Deleting"
	// AdmissionKubernetes means that Kubernetes itself wrote it.
	AdmissionKubernetes AdmissionReason = "WrittenByKubernetes"
	// AdmissionExempted means that exemptions apply for all rules.
	AdmissionExempted AdmissionReason = "Exempted"
	// AdmissionViolated means that it violates a rule.
	AdmissionViolated AdmissionReason = "Violated"

	// The others mean that it wasn't judged. It was denied if a rule has onJudgeFailure: Block,
	// and admitted otherwise.

	// AdmissionUnjudged means that a judge didn't answer.
	AdmissionUnjudged AdmissionReason = "JudgeFailed"
	// AdmissionFlagged means that it was admitted without an answer from the LLM, although the
	// decision model had found a violation.
	AdmissionFlagged AdmissionReason = "JudgeFailedFlagged"
	// AdmissionUnreviewable means that there is no usable answer and the manifest may be
	// the cause, because the LLM refused for example.
	AdmissionUnreviewable AdmissionReason = "Unreviewable"
	// AdmissionTooBig means that the manifest is too big to judge.
	AdmissionTooBig AdmissionReason = "ManifestTooBig"
	// AdmissionRulesTooBig means that the rules together are too big to judge anything.
	AdmissionRulesTooBig AdmissionReason = "RulesTooBig"
	// AdmissionTooMany means that somebody's share of the judges is used up, or that all
	// users together have more to judge than the judges can do.
	AdmissionTooMany AdmissionReason = "TooManyRequests"
	// AdmissionRateLimited means that the quota at a judge's provider is used up.
	AdmissionRateLimited AdmissionReason = "JudgeRateLimited"
	// AdmissionTooShort means that the client's timeout was too short.
	AdmissionTooShort AdmissionReason = "TimeoutTooShort"
	// AdmissionCanceled means that the client didn't wait for the answer.
	AdmissionCanceled AdmissionReason = "Canceled"
	// AdmissionUnreadable means that the request couldn't be read.
	AdmissionUnreadable AdmissionReason = "Unreadable"
	// AdmissionError means that dot-policy failed.
	AdmissionError AdmissionReason = "Error"
)

// Admission records the answer to an admission request.
func Admission(admitted bool, reason AdmissionReason, duration time.Duration) {
	decision := "denied"
	if admitted {
		decision = "admitted"
	}
	admissions.WithLabelValues(decision, string(reason)).Observe(duration.Seconds())
}

// AdmissionWarning records a request that rules in Audit mode may warn about.
func AdmissionWarning(reason AdmissionReason) { warnings.WithLabelValues(string(reason)).Inc() }

// CertificateExpiry records when the webhook's certificate expires.
func CertificateExpiry(at time.Time) { certificateExpiry.Set(float64(at.Unix())) }

// NotEnforced records how many rules aren't enforced, by reason.
func NotEnforced(byReason map[string]int) {
	notEnforced.Reset()
	for reason, rules := range byReason {
		notEnforced.WithLabelValues(reason).Set(float64(rules))
	}
}
