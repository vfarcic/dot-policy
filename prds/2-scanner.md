# PRD #2: Scanner (placeholder)

**Issue**: [#2](https://github.com/vfarcic/dot-policy/issues/2)
**Status**: Placeholder. Start only if [PRD #1](1-admission-controller.md) succeeds.
**Priority**: Low
**Created**: 2026-12-26

## Problem

Some problems in running resources aren't practical to express as Prometheus alerts. Crossplane, ACK, CloudNativePG and custom CRDs each report status differently, and alerting on them means writing a metric and an alert per CRD: the same per-kind work PRD #1 avoids for admission.

## Solution

Scheduled scans. Jev checks resources against plain-English rules ("cloud resources should be ready and in sync", "database clusters should have a recent successful backup"). Nothing is notified on Jev's word. Every flag goes to an agent with read-only cluster access, which investigates and either discards it or suggests remediation.

Rule-based audit of running resources is not part of this PRD: it's the audit mode of PRD #1. This PRD covers the agent investigation on top of it.

## First task

Decide whether the scanner belongs in this repository or a separate project. It would reuse the rule CRD, the Jev client and the audit engine from PRD #1.

## What's known

- Jev needs concrete rules. With open-ended questions ("is anything wrong here?") its scores bunched together, and no threshold separated real issues from non-issues.
- Jev is weak at numbers, dates and reasoning across records, which most metric and log problems need. Those stay with Prometheus and Alertmanager.
- Untested: the admission results suggest rules over resource state could work the same way, but no scan has been run.

## Requirements that admission doesn't have

| Requirement | Reason |
|---|---|
| Memory of discards | A scheduled scan sees the same non-issue every run; without it the agent re-investigates every cycle |
| Sampling of what Jev passed | Misses are silent in a scan; sending a random sample to the agent is the only way to measure them |
| Deduplication | One issue must not become one investigation per scan |
| Agent permissions without Secrets | Resource content can carry injected instructions |

## Milestones

- [ ] Decide: same repository or a separate project
- [ ] Test: health rules on resource state across Crossplane, ACK, CNPG and custom CRDs, healthy and broken
- [ ] Agent investigation of flags, with discard memory and deduplication
- [ ] Miss sampling and reporting
- [ ] Remediation suggestions delivered somewhere people act on them
