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

package metrics

import (
	"errors"
	"testing"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/vfarcic/dot-policy/internal/judge"
)

// TestMetrics checks the names and labels, which dashboards depend on, and that none
// of them identifies a resource or a rule.
func TestMetrics(t *testing.T) {
	hooks := Hooks()
	hooks.Called(judge.Call{Component: judge.ComponentDecisionModel, Duration: time.Second})
	hooks.Called(judge.Call{Component: judge.ComponentLLM, Err: errors.New("x")})
	hooks.Failed("secret-rule", judge.Resource{Name: "secret-name"},
		judge.Failure{Component: judge.ComponentLLM, Reason: judge.ReasonTimeout})
	hooks.Overturned(judge.Overturn{Rule: "secret-rule"})
	Judged([]judge.Verdict{{Rule: "secret-rule", Outcome: judge.Violated}})
	Audited(AuditFinished, time.Now(), time.Second)
	DailyJudgments(1, 2)
	Pending(3)
	Admission(false, AdmissionViolated, time.Second)
	Admission(true, AdmissionUnjudged, time.Second)
	Admission(false, AdmissionError, time.Second)
	AdmissionWarning(AdmissionViolated)
	CertificateExpiry(time.Now())

	families, err := metrics.Registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]map[string]bool{}
	for _, family := range families {
		values := map[string]bool{}
		for _, metric := range family.Metric {
			for _, label := range metric.Label {
				values[label.GetName()+"="+label.GetValue()] = true
			}
		}
		got[family.GetName()] = values
	}
	for name, labels := range map[string][]string{
		"dot_policy_judgments_total": {"outcome=Violated"},
		"dot_policy_judge_request_duration_seconds": {
			"component=decision_model", "result=answered", "component=llm", "result=failed",
		},
		"dot_policy_judge_failures_total":                  {"component=llm", "reason=Timeout"},
		"dot_policy_overturns_total":                       {},
		"dot_policy_audit_duration_seconds":                {"result=finished"},
		"dot_policy_audit_pending_resources":               {},
		"dot_policy_audit_last_finished_timestamp_seconds": {},
		"dot_policy_audit_daily_judgments":                 {},
		"dot_policy_audit_daily_judgments_limit":           {},
		"dot_policy_admission_duration_seconds": {
			"decision=denied", "reason=Violated", "decision=admitted", "reason=JudgeFailed", "reason=Error",
		},
		"dot_policy_admission_warning_requests_total":             {"reason=Violated"},
		"dot_policy_webhook_certificate_expiry_timestamp_seconds": {},
	} {
		if got[name] == nil || len(got[name]) != len(labels) {
			t.Errorf("%s has the labels %v, want %v", name, got[name], labels)
		}
		for _, label := range labels {
			if !got[name][label] {
				t.Errorf("%s has no %s", name, label)
			}
		}
	}
}
