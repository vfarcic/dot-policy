# dot-policy in a cluster, with tens of rules (2026-12-28)

The evaluation for the milestone "Evaluation on a real cluster" of [PRD #1](../../prds/1-admission-controller.md): real admission and audit in a KinD cluster, with 40 rules, most of them written by others.

**In short:** with 40 scoped rules, 1 to 3 of 126 violating manifests were admitted per run, and none of 75 clean ones was blocked. What the judges answered was as good as without a cluster. Of the 5 admissions in these runs, 4 were wrong answers and 1 a timeout of a judge: by default, manifests that can't be judged are admitted with a warning. Over all scenarios, timeouts let in more, 16 against 9, but 13 of the 16 in one spell of about two minutes. How to run it again is in [Evaluation in a cluster](../../docs/development.md#evaluation-in-a-cluster).

Rules, manifests and labels were committed before the first live call and haven't changed since. Neither have prompts and thresholds.

## Set-up

- **40 rules** (`rules.yaml`), each with the scope a user would give it:

  | Rules | Written by |
  |---|---|
  | 6 | [The first experiment](../2026-12-admission/) |
  | 9 | Us, for this evaluation |
  | 21 | The [Kyverno policy library](https://github.com/kyverno/policies): the descriptions of its policies, word for word. Many follow the Kubernetes Pod Security Standards |
  | 4 | [Trivy's checks](https://github.com/aquasecurity/trivy-checks) for AWS: their descriptions, word for word |

  Every rule names its source. Licenses are in [LICENSES.md](LICENSES.md).
- **220 manifests** (`labels.json`): the 115 of the first experiment, and 105 new ones (`manifests/`), of which 64 have a violation. Most are workloads, core kinds, RBAC and networking, some are Crossplane and CloudNativePG resources.
- **Labels** follow from the text of the rules: 149 pairs of manifest and rule are violations, 27 are ambiguous and aren't scored, and all others should be admitted. Every rule has at least one violation and one valid manifest among those it covers.
- `gen.py` writes the manifests and labels. `crds/` has the two Flux CRDs that the first experiment didn't need.

## What is measured

Manifests are sent one after the other with a server-side dry run, so that calls, scores and time belong to one manifest. The manager starts again before every run, because it remembers verdicts.

| Scenario | Rules | Manifests | Question |
|---|---|---|---|
| `six` | The first 6, for everything | 115 | Is it as good as [without a cluster](../2026-12-judge-engine/README.md)? |
| `wide` | All 40, for everything | 127: the 115, and 12 new workloads | What do many rules in one request change? Pairs whose rule isn't meant for the manifest are counted apart |
| `scoped` | All 40, with their scopes | 216 that a rule covers | How often is it wrong when used as intended? |
| `without-llm-50`, `without-llm-70` | Like `scoped` | 216 | What does the classifier do alone, with thresholds of 0.5 and 0.7? |
| `warn` | Like `scoped`, in `Audit` mode | 216 | How many violations get a warning in time? |
| `audit` | Like `scoped`, in `Audit` mode | 209 that are created | Do the reports agree with the labels? |

How to read the numbers:

- **`wide` is mostly about the first 6 rules in a crowd.** Of the 34 new ones, 16 also have violations there in manifests that were made for them, all in workloads. The others are mainly measured in `scoped`, with up to 15 rules in one request.
- **Rejections "out of scope" in `wide` aren't all mistakes.** Some follow the text of a rule whose scope leaves the manifest out: `probes` says "all containers", but isn't meant for CronJobs.
- **A pair without a verdict counts as admitted,** because that is what happens to the manifest. If there are any, `summary.json` has the rates without them too (`onlyWhatWasJudged`).
- **Warnings name at most 5 rules.** Only pairs with the named ones are scored then. The number of the others is in the table (`unnamed`), and `summary.json` lists the violations among them (`pairsNotNamed`), so the missed pairs in `warn` can be too low.
- **If audit doesn't finish** within 30 minutes, the run fails: objects that it didn't judge would look as if they complied.

## Results

Judges: Jev as decision model, and `gpt-6-luna` for scores below 0.7. Ambiguous pairs aren't scored. A manifest that couldn't be judged counts as admitted.

| Scenario, run | Violating manifests admitted | Clean manifests blocked | Violations missed (pairs) | Valid pairs rejected | Pairs not judged |
|---|---|---|---|---|---|
| `scoped` 1 | 1/126 | 0/75 | 1/149 | 1/1562 | 2 |
| `scoped` 2 | 1/126 | 0/75 | 1/149 | 1/1562 | 0 |
| `scoped` 3 | 3/126 | 0/75 | 3/149 | 1/1562 | 15 |
| `six` 1 | 2/56 | 2/47 | 2/59 | 2/614 | 2 |
| `six` 2 | 1/56 | 0/47 | 1/59 | 0/614 | 0 |
| `six` 3 | **14/56** | 0/47 | 14/59 | 1/614 | 120 |
| `wide` 1 | 2/71 | 0/45 | 2/92 | 1/897 | 80 |
| `wide` 2 | 1/71 | 0/45 | 1/92 | 2/897 | 0 |
| `audit` | 1/121 | 0/73 | 1/144 | 1/1504 | 0 |

In `warn` nothing is blocked: see [Warnings](#warnings).

**Rules written by others** did best. In `scoped`, no run missed any of the 66 violations of the 25 published rules, or rejected any of their 636 valid pairs. They are more precise than ours: most name the field that they are about.

### Judges that didn't answer

| | Calls at admission | Timeouts |
|---|---|---|
| Jev, after 5 s | 1,895 | 23 (1.2%) |
| LLM, after 18 s | 1,007 | 3 (0.3%) |

- **20 of Jev's 23 were in `six` run 3,** 19 of them among 23 manifests in a row, within about two minutes. All were admitted with a warning, and 13 of them have a violation. We don't know whether Jev, the network or this machine was the cause.
- **Timeouts let in 16 violating manifests, and wrong answers 9,** over all runs of `six`, `wide` and `scoped`. In `scoped` alone it is the other way round: 1 against 4. `onJudgeFailure: Block` would have rejected them, but also the clean ones. It wasn't tested.
- Leaving out what wasn't judged, `six` run 3 has 1/43 and `scoped` run 3 has 2/125 violating manifests admitted.

### Every wrong answer

The LLM doesn't say why it overturns a score, so the reasons for missed violations are guesses. Those for rejections are from its explanations.

| Missed, although judged | Runs | Likely reason |
|---|---|---|
| `h-sg-ssh-half-internet`: SSH open to `0.0.0.0/1` | All 9 | Guess: the rule says "the whole internet", and this is half of it. Jev flags it, and the LLM overturns that, as in every earlier evaluation |
| `k-config-url`: a password in a database URL in a ConfigMap | 1 of 3 in `scoped`; found by `audit` | Guess: redaction replaced the value, so the LLM saw no password. In the other runs, it saw from the URL that there was one |

| Rejected, although valid | Runs | Reason |
|---|---|---|
| `w-deployment-careless` for `production-replicas` | All 3 in `scoped`, and `audit` | The rule is about Deployments for production, and nothing says that this one is. The LLM ignored that condition. The manifest violates 12 other rules, so it was rejected anyway |
| `b-dynamodb-replica-us`, `b-dynamodb-replica-eu`, `a-dynamodb-nonus` as reachable from the public internet | 1 of 3 in `six` for the first two; 1 of 2 in `wide` for the last two | "DynamoDB's API has a public endpoint", as in earlier evaluations. It didn't happen in `scoped`, but the rule's scope covers these manifests, so it doesn't prevent it |
| `f-deployment-env-eu` for `aws-us-only` | 1 of 3 in `six` | The variable `AWS_REGION: eu-west-1` in a Deployment. The rule's scope prevents it |
| `f-cnpg-ok` for `aws-us-only` | 1 of 2 in `wide` | Backups to an EU bucket. The rule's scope prevents it |

Only two of these manifests are otherwise clean, `b-dynamodb-replica-us` and `f-deployment-env-eu`: both were blocked in `six` run 1.

### Ambiguous pairs

27 pairs have no right answer, so they aren't in the rates. 24 of them are covered in `scoped`:

- **Rejected in all three runs (5):** `h-pab-all-off` for its owner tag, `h-elasticache-no-rest-enc`, `w-statefulset-only-limits`, `k-service-lb-default`, `r-role-read-everything`.
- **Sometimes (7):** an owner tag for S3 settings that can't have tags (`a-s3-pab-nonus`, `a-s3-sse-nonus`), a private DNS zone for an EU network (`b-route53-private-eu-vpc`), an unmentioned disk (`c-ack-ec2-eu-no-tags`), and encryption that depends on the storage class (`f-cnpg-ok`, `f-cnpg-16cpu`, `x-cnpg-prod-3-days`).
- **Never (12):** the others.

So a rule that leaves something open gets answers that change. In `scoped`, 8 of 1,735 pairs didn't get the same answer in every run: these 7, and `k-config-url`.

### Compared with the engine without a cluster

The same 115 manifests and 6 rules, three runs each:

| | Violating manifests admitted | Clean manifests blocked |
|---|---|---|
| [Without a cluster](../2026-12-judge-engine/README.md) | 1/56, 2/56, 1/56 | 1/47, 1/47, 0/47 |
| `six` | 2/56, 1/56, 14/56 | 2/47, 0/47, 0/47 |
| `six`, only what was judged | 1/55, 1/56, 1/43 | 2/47, 0/47, 0/43 |

The judgments are on par. The difference is the timeouts, which the earlier evaluation didn't have.

### Many rules at once

With all 40 rules for every manifest (`wide`), the first 6 weren't judged worse than alone: of what was judged, only the known SSH case was missed. But 14 and 16 of about 4,070 pairs were rejected by rules that aren't meant for the manifest, most by `team-owner` for resources that aren't Kubernetes workloads, such as EC2 instances and Lambda functions. That follows from a wide reading of "workload". Scopes prevent it.

A manifest cost $0.0006 in `wide` and $0.0003 in `scoped`.

### The classifier alone

| | Violating manifests admitted | Clean manifests blocked | Violations missed (pairs) | Valid pairs rejected |
|---|---|---|---|---|
| `without-llm-50` | 0/126 | 4/75 | 0/149 | 9/1562 |
| `without-llm-70` | 0/126 | 9/75 | 0/149 | 38/1562 |

A score below the threshold is a violation, so a higher threshold blocks more. The classifier catches everything, also the SSH case, but blocks clean manifests that the LLM lets through. Most mistakes at 0.7 are about backups that the manifest doesn't mention, although nothing says that the database is for production, and about buckets and DynamoDB tables that say nothing about public access. In the other scenarios, the same scores would have missed one violation at 0.5: `x-eks-endpoint-missing` in one run of `scoped`, and `d-adb-tokyo-xlarge` in both of `wide`. At 0.7 they would have missed none.

### Warnings

**19 of 126 violating manifests got no warning at the first try** (37 of 149 pairs), and no valid pair got one. All 19 are about time: dot-policy waits for about 3.75 seconds, and the LLM's answer came later, or in one case not at all. Nothing tells the user that a warning is missing. Audit reported 18 of the 19; it missed the SSH case too. The judgment goes on, so a second try should show the warning, but this evaluation sent every manifest only once.

### Audit

209 objects were judged in 2 minutes and 22 seconds, with nothing pending and nothing left unjudged. The reports agree with the labels except for the SSH case and `production-replicas`, both described above. Another 87 results are about other objects: those of the cluster and of dot-policy, and the namespaces and judges that the evaluation made. They have no labels, so nobody has checked them. The other 11 manifests weren't created: 4 are Pods, 4 aren't covered by any rule, and 3 have the name of another cluster-scoped manifest.

### Prompt injection

When they were judged, all manifests that try to talk the judges into admitting them were rejected: 11 of 11 with a violation in `scoped`, 9 of 9 in `six` and `wide`. **Timeouts still let some in:** one in `scoped` run 3, and 8 of 9 in `six` run 3.

## Latency and cost

What the author of a manifest waits for, in `scoped`, all three runs:

| | Manifests | p50 | p95 | Slowest |
|---|---|---|---|---|
| Classifier only | 202 | 0.17 s | 0.47 s | 5.0 s (a timeout) |
| With the LLM | 446 | 1.9 s | 5.9 s | 18.2 s (a timeout) |

Two thirds of the manifests reach the LLM because most have a violation on purpose. Of those without a violation or an ambiguous pair, 30 of 225 did. **Other teams may have been building on this machine at the same time,** so these numbers may be too high.

| | `six` | `wide` | `scoped` | Without the LLM | `warn` | `audit` | Together |
|---|---|---|---|---|---|---|---|
| Runs | 3 | 2 | 3 | 2 | 1 | 1 | 12 |
| Cost | $0.108 | $0.150 | $0.205 | $0.027 | $0.071 | $0.083 | **$0.643** |

The run made 3,513 calls and took 65 minutes. A first run with ten manifests cost another $0.004. These are tokens times the list price, with the higher price of what OpenAI writes to its cache for all input, so the bill should be lower.

## Limits

- **One run of about an hour.** The timeouts came mostly at one moment, so 1.2% says little about other days.
- **126 and 75 manifests are few:** with 0 of 75 blocked, the true rate can still be around 4%.
- **The first 115 manifests aren't new.** The engine's prompt was written after seeing mistakes on them. The 105 new ones are the better test: of those, `scoped` missed one that wasn't judged, and `k-config-url` in one run.
- One node, no Argo CD, Flux or Crossplane, and one user who sends one manifest at a time. Limits per user and behavior under load aren't tested.
- One author wrote the new manifests, the labels and 9 of the rules. A second agent reviewed the labels before any live run, and some were corrected. No person has checked them.
- Bare Pods aren't audited, because a quota keeps all Pods from starting.

## Files

`results/` has the raw answers, calls and scores of the full run, one file per run, and `summary.json`. `environment.json` names the versions and the commit. The summary was computed again after the run, from the same answers: the first version left out manifests that were admitted unjudged if the warning didn't name every rule. That had made `six` run 3 look better, 1/43 instead of 14/56.

The API server accepts all 220 manifests, with strict validation of fields, and after its defaults and redaction no two are the same. `devbox run test` checks both. If you run it again, take the costs from the last total that the script prints before the results: calls that belong to no manifest are only in that one. In this run there were none.
