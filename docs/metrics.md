# Metrics

The manager serves metrics for Prometheus over HTTPS on port 8443. Whoever reads them needs the ClusterRole `dot-policy-metrics-reader`. With the Prometheus operator, set `serviceMonitor.enabled` in the [chart](installing.md#chart-values).

Alert on these:

- `dot_policy_rules_not_enforced` above 0: enforced rules that let everything through, or don't block during outages as they should
- `dot_policy_audit_last_finished_timestamp_seconds` getting old, with your `-audit-interval` in mind: a manager that doesn't run can't say so in the rules' status
- `dot_policy_judge_failures_total` rising: by default, enforced rules [admit what can't be judged](admission.md#when-there-is-no-answer)
- `dot_policy_admission_duration_seconds_count` with the reason `JudgeRateLimited` rising: enforced rules aren't judged because of a [rate limit](admission.md#rate-limits-of-the-providers)
- The same with `ManifestTooBig`, `Unreviewable`, `Unreadable`, `TimeoutTooShort`, `Canceled` or `TooManyRequests`, and the decision `admitted`: somebody may be getting around the rules
- `dot_policy_webhook_certificate_expiry_timestamp_seconds` less than two weeks away: the certificate is normally renewed a month before

## All metrics

No label names a rule, resource or namespace.

| Metric | |
|---|---|
| `dot_policy_judgments_total` | Verdicts by `outcome` |
| `dot_policy_judge_request_duration_seconds` | Requests by `component` (`decision_model`, `llm`) and `result` |
| `dot_policy_judge_failures_total` | Verdicts that couldn't be reached, by `component` and `reason` |
| `dot_policy_overturns_total` | Low scores that the LLM found to be wrong |
| `dot_policy_audit_duration_seconds` | Audits by `result` (`finished`, `interrupted`, `failed`) |
| `dot_policy_audit_pending_resources` | Resources the last audit left to judge |
| `dot_policy_audit_last_finished_timestamp_seconds` | When the last audit finished |
| `dot_policy_audit_daily_judgments`, `dot_policy_audit_daily_judgments_limit` | Judgments that count towards the daily limit, and the limit |
| `dot_policy_admission_duration_seconds` | Admission requests that enforced rules can reject, by `decision` (`admitted`, `denied`) and `reason`, such as `Violated`, `Complies`, `Exempted`, `JudgeFailed`, `JudgeFailedFlagged` (the classifier had flagged it), `RulesTooBig` or `Error` |
| `dot_policy_admission_warning_requests_total` | Requests that rules in `Audit` mode cover, by `reason`. `Violated` means that there was a [warning](admission.md#warnings-from-rules-in-audit-mode), `TooManyRequests` that there was no place to judge it, and `TimeoutTooShort` that the judges took too long |
| `dot_policy_rules_not_enforced` | Rules in `Enforce` mode that aren't enforced as they should be, by `reason` |
| `dot_policy_webhook_certificate_expiry_timestamp_seconds` | When the certificate that dot-policy made expires |
