# dot-policy in a cluster, with tens of rules (prepared 2026-12-27)

The evaluation for the milestone "Evaluation on a real cluster" of [PRD #1](../../prds/1-admission-controller.md): real admission and audit in a KinD cluster, with 40 rules, most of them written by others.

**It hasn't been run with real judges yet, so there are no error rates here.** Rules, manifests and labels are done, and were committed before any live call. How to run it is in [Evaluation in a cluster](../../docs/development.md#evaluation-in-a-cluster).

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

## What is known so far

The API server accepts all 220 manifests, with strict validation of fields, and after its defaults and redaction no two are the same. `devbox run test` checks both.

The rest is from a run of all seven scenarios, each once, with fake judges on Kubernetes 1.37, at commit `5bfccd0`. The fake judges know the answers and reject for every rule or for none, so this says nothing about error rates or latency:

- In every scenario, all violating manifests were rejected, warned about or reported, and no valid one was. No request failed, and no pair was without a verdict.
- Every covered manifest caused its own calls, and audit finished in 75 seconds with nothing pending.
- The meter counted 2,017 calls, of which the results have 1,896. The other 121 are from the start of `audit`: the manager starts again while the rules of `warn` are still there, and begins with the cluster's own objects. The limits include such calls, but `summary.json` doesn't. For the costs of a run, use the last total that the script prints before the results.

## Limits

- One node, no Argo CD, Flux or Crossplane, and one user who sends one manifest at a time. Limits per user and behavior under load aren't tested.
- One author wrote the new manifests, the labels and 9 of the rules. A second agent reviewed the labels before any live run, and some were corrected. No person has checked them.
- Bare Pods aren't audited, because a quota keeps all Pods from starting.
