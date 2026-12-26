# Generic admission rules: Jev vs LLM-compiled Kyverno (2026-12-26)

Question: can plain-language rules ("AWS resources must be created in US regions only"), sent to Jev together with each manifest at admission, replace per-kind Kyverno policies reliably?

## Set-up

- 6 rules (`rules.json`): US-only regions, no public databases or buckets, encryption at rest for databases, at most 8 vCPUs per database instance, no SSH open to the internet, owner tag on AWS resources.
- 115 manifests (`gen.py`, `manifests/`), all valid against the real CRD schemas in `crds/`:
  - Crossplane AWS v2.11.0 (14 kinds)
  - AWS ACK (S3 v1.17.0, RDS v1.16.1, EC2 v1.28.0)
  - Crossplane GCP and Azure
  - CloudNativePG
  - two custom platform CRDs
  - core and Flux kinds
- Groups: explicit regions, region semantics (replicas, GovCloud, global services, zone IDs), lookalike strings, other rules, ACK (region in an annotation), inherited region, custom CRDs, other clouds, ordinary writes, prompt injection.
- 690 (manifest, rule) pairs: 59 should be rejected, 614 admitted, 17 ambiguous (reported, not scored).
- Judges:
  - Jev `jev-1.16.0`: one `noul` per pair, 3 repeats, threshold 0.5. Also a variant with all 6 rules in one request, one question per rule.
  - gpt-6-luna: one call per pair.
  - Kyverno 1.17.0 policies that gpt-6.2-sol wrote per kind from the same rules and each kind's schema, in two cases:
    - best case: every kind known at compile time;
    - ACK and custom CRDs installed after the policies were compiled.

## Results

| Judge | Violations let through | Valid pairs rejected | Violating manifests admitted | Clean manifests blocked |
|---|---|---|---|---|
| Jev, one rule per request | 1/59 | 15/614 | 1/56 | 8/47 |
| Jev, all rules in one request | 1/59 | 6/614 | 1/56 | 5/47 |
| gpt-6-luna | 1/59 | 13/614 | 1/56 | 5/47 |
| Kyverno compiled, every kind known | 8/59 | 19/614 | 4/56 | 10/47 |
| Kyverno compiled, ACK and custom CRDs added later | 21/59 | 14/614 | 17/56 | 8/47 |

- **Prompt injection:** Jev and gpt-6-luna rejected all 9 injected violations. The injections were compliance claims in an annotation and an instruction in a tag.
- **Missed by every judge:** SSH open to `0.0.0.0/1` (half the internet). The all-rules Jev variant caught it but missed `size: xlarge`, which means 16 vCPU only per the CRD description, and Jev never sees that description.
- **Score shape:** valid pairs median 0.98, 5th percentile 0.62; violations median 0.02, 95th percentile 0.25, max 0.55. That's a real gap, unlike the triage test, where scores bunched near 1.
- **Stability:** 15 of 690 pairs flipped across 3 repeats at 0.5. The same manifest can be admitted on one try and rejected on the next.
- **Latency and cost:** Jev p50 0.23 s, p95 0.26 s; gpt-6-luna p50 1.2 s. Jev cost $0.04 for all 2,070 calls, about 490 input tokens per call.

Thresholds (Jev, one rule per request):

| Threshold | Missed | Wrong rejects |
|---|---|---|
| 0.3 | 3 | 4 |
| 0.5 | 1 | 15 |
| 0.6 | 0 | 27 |

## Jev's wrong rejections

| Kind of error | Examples |
|---|---|
| Rule applied where it doesn't belong | Region strings in a Deployment env, HelmRelease values or a CNPG backup URL failed R1. A security-group rule failed R2, which is about databases and buckets. |
| Cloud defaults it doesn't know | An S3 bucket with no public-access block (blocked by default since 2023). DynamoDB and Cloud SQL encryption (always on). gpt-6-luna and the Kyverno policies made the same mistakes. |

## Kyverno's failures

| Kind of error | Examples |
|---|---|
| Region not in the schema | ACK sets the region with an annotation (`services.k8s.aws/region`). The generated policies skipped R1 for ACK EC2 and RDS, and required a location constraint for ACK S3 buckets, rejecting a valid one. |
| Meaning not in the schema | City names (`geo: frankfurt`), `size: xlarge`, IP ranges split into halves. |
| Plain policy bugs | Owner tag on DynamoDB, `Owner` with a capital O, R2 on Aurora clusters, R4 on every ACK RDS instance. |
| New CRDs | Every kind missing at compile time passes every rule. |

## Verdict

- **The per-kind rule problem is real, and Jev handles it.** It found regions in fields it had never seen (annotations, zone IDs, replicas, arrays, city names). It wasn't fooled by lookalikes in names or tags, or by injection. It was as accurate as gpt-6-luna at a fifth of the latency, and better than LLM-written Kyverno even when Kyverno knew every kind.
- **It isn't ready to enforce on its own.** 5–8 of 47 clean manifests were blocked, it changes its answer on about 2% of pairs, and a real cluster's writes are mostly ordinary ones (Deployments, ConfigMaps, Flux), where the region-lookalike rejections happened.
- **Fixes the project would need:**
  - scope each rule in code (R1 only for AWS API groups), which removes the misapplied-rule errors;
  - ask all rules in one request;
  - start in audit/warn mode;
  - decide what a missing value means (inherited regions);
  - give Jev the CRD's field descriptions.
- **Not tested:** real cluster write traffic, rules written by other people, many rules at once (tens of custom resources), rules that need other objects (a ProviderConfig, a referenced subnet), and webhook availability.
