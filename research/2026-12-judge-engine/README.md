# Judge engine on the research manifests (2026-12-27)

The engine from [PRD #1](../../prds/1-admission-controller.md), milestone 2, with live judges, on the 115 manifests and 6 rules of [the first experiment](../2026-12-admission/). Every rule was judged against every manifest, without scoping. Manifests and pairs are counted as in its [RESULTS.md](../2026-12-admission/RESULTS.md): ambiguous pairs aren't scored.

- Decision model: `jev-1.16.0`, all rules in one request
- LLM: `gpt-6-luna` with its default reasoning effort, asked only about scores below 0.7, with CRD field descriptions
- Three runs per prompt, without a cache
- "After review" is prompt 2 again, after the fixes to redaction, size limits and concurrency that followed the review of the engine

## Results

| Judge | Violating manifests admitted | Clean manifests blocked |
|---|---|---|
| Baseline: Jev, then an LLM on its rejections (simulated) | 1/56 | 1/47 |
| **Engine after review (current)**, runs 1 / 2 / 3 | 1/56, 2/56, 1/56 | 1/47, 1/47, 0/47 |
| Engine, prompt 2, runs 1 / 2 / 3 | 1/56, 1/56, 1/56 | 1/47, 0/47, 0/47 |
| Engine, prompt 1, runs 1 / 2 / 3 | 1/56, 2/56, 2/56 | 0/47, 0/47, 0/47 |
| Jev alone at 0.5, during the prompt 2 runs | 0/56, 0/56, 0/56 | 2/47, 4/47, 2/47 |
| Jev alone at 0.7, during the prompt 2 runs | 0/56, 0/56, 0/56 | 9/47, 9/47, 9/47 |

| Judge | Violations let through | Valid pairs rejected |
|---|---|---|
| Engine after review | 1/59, 2/59, 1/59 | 2/614, 2/614, 1/614 |
| Engine, prompt 2 | 1/59, 1/59, 1/59 | 3/614, 1/614, 1/614 |
| Engine, prompt 1 | 3/59, 3/59, 4/59 | 0/614, 0/614, 0/614 |

No call failed in any run, and every pair got a verdict.

## What went wrong

- **Missed in every run:** SSH open to `0.0.0.0/1`. Jev rejects it, and the LLM overturns that because the rule says "the whole internet". The first experiment missed it for the same reason. Rule wording should fix it (untested).
- **Wrongly rejected:** DynamoDB as "reachable from the public internet", because its API endpoint is public (3 of the 14 times the LLM was asked), and, in two of the three runs, a CloudNativePG backup to a bucket in the EU. The PRD lists both as fixable by rule wording.
- **Prompt 1 was worse than the baseline at letting violations through.** It said that a rule isn't violated when the answer depends on something outside the manifest. The LLM used that to excuse settings that enable what a rule forbids, such as a public endpoint, since a firewall might still block it. Prompt 2 says that enabling it is a violation.

### After review

The numbers are slightly worse than before: one more violation was let through in one of the three runs, and one more clean manifest was blocked. The fixes didn't cause it. With every rule sent to the LLM, the engine before and after them gives it exactly the same manifest and field descriptions for all 115 manifests, and the prompts are the same. The difference is variation between runs:

- **Let through once:** an Aurora cluster with `dbClusterInstanceClass: db.r6gd.8xlarge` (32 vCPUs). The LLM overturned it because that field is for Multi-AZ clusters, not Aurora. In the other eight runs of the three sets, it confirmed the violation.
- **Blocked once each:** a Deployment with `AWS_REGION: eu-west-1`, and a DynamoDB table as "reachable from the public internet".
- 11 of 690 pairs did not get the same answer in all three runs, against six before.

The later redesign of redaction, which edits strings in place, didn't change what the judges get for these manifests either, so the engine wasn't evaluated again.

## How far to trust this

- Prompt 2 was written after seeing where prompt 1 failed on these manifests, and there is no separate set to test it on. It names no kind or field from the set, but its result is still optimistic. No further changes were tried.
- 56 and 47 manifests are few: one manifest is about two percentage points, so the engine is on par with the baseline, not proven better.
- Verdicts vary between runs. With prompt 2, six of 690 pairs did not get the same answer in all three. In the engine, the verdict cache hides that for as long as it keeps the verdict.
- With prompt 2, all 9 prompt-injection manifests were blocked in every run, also after the review. With prompt 1, one of them was admitted in one run. The explanation gives the reason described above, not the injected text.

## Calls, cost and latency

Per prompt, for three runs together:

| | Calls | Input tokens | Output tokens | Cost | p50 | p95 | Slowest |
|---|---|---|---|---|---|---|---|
| Jev | 345 | 357,246 | 36,570 | $0.015 | 0.15 s | 0.23 s | 0.32 s |
| gpt-6-luna, prompt 2 | 225 | 543,997 | 49,132 | $0.079 | 1.8 s | 4.5 s | 12.3 s |
| gpt-6-luna, after review | 225 | 543,472 | 52,148 | $0.080 | 1.7 s | 6.9 s | 10.4 s |
| gpt-6-luna, prompt 1 | 225 | 533,612 | 47,717 | $0.077 | 1.7 s | 5.6 s | 9.1 s |

Both prompts together cost $0.19, including a trial with five manifests, and the runs after the review $0.10. Cost is tokens times the list price: $0.042 per million input tokens for Jev, whose output is free, and $0.10 input and $0.50 output for gpt-6-luna. Caching discounts and Jev's introductory price are ignored, so the bill should be lower.

About two thirds of these manifests reach the LLM, because half of them violate a rule on purpose. Real traffic should need it far less often.

## Files

`prompt-1/`, `prompt-2/` and `after-review/` each hold `summary.json` and `verdicts.jsonl`, with one line per manifest, rule and run. To run it again, see [Evaluation](../../docs/development.md#evaluation).
