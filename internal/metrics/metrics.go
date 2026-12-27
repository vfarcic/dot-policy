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

// Package metrics counts what the judges and audit do. No label holds the name of a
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
	pending = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "dot_policy_audit_pending_resources",
		Help: "Resources the last finished audit left to judge, because of the limit or a failing judge for example.",
	})
)

func init() {
	metrics.Registry.MustRegister(judgments, requests, failures, overturns, audits, pending)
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

// Audited records an audit.
func Audited(result AuditResult, duration time.Duration) {
	audits.WithLabelValues(string(result)).Observe(duration.Seconds())
}

// Pending records how many resources a finished audit left to judge.
func Pending(resources int) { pending.Set(float64(resources)) }
