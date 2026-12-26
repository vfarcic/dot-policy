# PRD #1: Admission controller for plain-English policies

**Issue**: [#1](https://github.com/vfarcic/dot-policy/issues/1)
**Status**: Planned
**Priority**: High
**Created**: 2026-12-26

## Problem

Policy engines such as Kyverno match specific fields of specific kinds. A rule like "AWS resources must be created in US regions only" applies to every CRD that can create an AWS resource: Crossplane providers, ACK controllers, platform abstractions with their own fields (`geo: frankfurt`), and core kinds that merely mention a region. Writing a policy for every permutation is tedious and error-prone, and a CRD installed after the policies were written passes every rule.

## Solution

Rules are custom resources written in plain English. A validating admission webhook sends each incoming manifest, together with the rules that apply to it, to a fast classifier (Jev, by TypeSafe AI). Manifests Jev admits go through. Manifests it rejects go to an LLM, which either confirms the rejection with an explanation the user sees, or overturns it as a false positive. Before anything is enforced, the same engine audits existing resources and records violations with explanations.

Kyverno and Alertmanager stay. They handle rules that can be spelled out exactly. This project handles rules that span more shapes than anyone wants to enumerate.

### Design decisions

| Decision | Reason |
|---|---|
| Each rule names the API groups it covers | Without scoping, ordinary writes (a Deployment with `AWS_REGION: eu-west-1`) were rejected and fell to the slow path |
| All rules for a manifest in one Jev request | Fewer wrong rejections than one rule per request (5/47 vs 8/47 clean manifests blocked) |
| The LLM gets the CRD field descriptions | Upjet CRDs carry the cloud defaults (DynamoDB encryption, sizes) that models otherwise guess wrong |
| No agent loop at admission | Webhooks time out after at most 30 s; an agent with cluster access adds latency and can leak what it reads into the denial message |
| Verdict cache per manifest hash | Answers vary slightly between runs; without a cache, reapplying until it passes is a way through |
| Every LLM overturn is logged | Overturns are the only way a Jev rejection becomes an admission, so they're the record of misses |
| Exemptions, like Kyverno's PolicyException | A wrong block costs minutes instead of a stuck deployment |
| Audit before enforcement | Rule wording gets fixed on real resources before anything is blocked |

## Evidence

A simulation on 2026-12-26: 6 plain-English rules, 115 manifests valid against real CRD schemas (Crossplane AWS/GCP/Azure, ACK, CloudNativePG, two custom platform CRDs, core and Flux kinds), 690 rule-manifest pairs, of which 59 violations. No cluster; manifests were judged directly.

| Judge | Violating manifests admitted | Clean manifests blocked |
|---|---|---|
| Jev alone, one rule per request | 1/56 | 8/47 |
| Jev alone, all rules in one request | 1/56 | 5/47 |
| gpt-6-luna alone | 1/56 | 5/47 |
| Kyverno policies written by gpt-6.2-sol per kind, every kind known | 4/56 | 10/47 |
| Same, ACK and custom CRDs installed after the policies | 17/56 | 8/47 |
| Jev, then an LLM on Jev's rejections (simulated) | 1/56 | 1/47 |

- Jev found regions in fields it had never seen: ACK annotations, zone IDs, replicas, arrays, city names. It wasn't fooled by lookalike strings or by prompt injection (9/9).
- Scores separated cleanly: valid pairs median 0.98, violations median 0.02.
- Jev p50 latency 0.23 s, against 1.2 s for gpt-6-luna.
- About 2% of pairs changed answer across three repeats.
- Every wrong block that survived the LLM pass was fixable by rule wording or CRD descriptions: DynamoDB encryption (`enabled: false` means an AWS-owned key), DynamoDB treated as public, a CloudNativePG backup to an EU bucket, an `owner` field where the rule said "tag".
- The one miss: SSH open to `0.0.0.0/1`. The rule said "the whole internet", and the models read it literally.

## Risks and open questions

| Risk | Mitigation or test |
|---|---|
| More rules mean more wrong blocks | API-group scoping; measure with tens of rules |
| Rules written by other people | Audit mode on real clusters before enforcement |
| Rules that need numbers, dates or other objects | Keep them in Kyverno or code; route "can't tell from the manifest" to the LLM instead of admitting |
| Jev or the LLM unavailable | Failure policy per rule; exclude system namespaces |
| GitOps tools apply related objects in one sync | Rejections must read well in Argo CD and Flux sync status |
| Not a compliance guarantee | Document it as a guardrail; exact rules where they're possible |

## Milestones

- [ ] Rule CRD with plain-English text, API-group scope and severity
- [ ] Judge engine: Jev for every manifest, an LLM with CRD descriptions on rejections, verdict cache, overturn log
- [ ] Audit mode: existing resources checked against rules, violations reported with explanations
- [ ] Rule-testing workflow: example manifests per rule, run before a rule is enabled
- [ ] Validating webhook in enforce mode, with exemptions, timeouts and failure policy
- [ ] Evaluation on a real cluster: wrong-block and miss rates with tens of rules, some written by others
- [ ] Tests passing for the engine and the webhook
- [ ] Documentation: installing, writing rules, reading verdicts, exemptions
