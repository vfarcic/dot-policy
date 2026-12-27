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
- **Labels** follow from the text of the rules: 149 pairs of manifest and rule are violations, 26 are ambiguous and aren't scored, and all others should be admitted. Every rule has at least one violation and one valid manifest among those it covers.
- `gen.py` writes the manifests and labels. `crds/` has the two Flux CRDs that the first experiment didn't need.

## What is measured

Manifests are sent one after the other with a server-side dry run, so that calls, scores and time belong to one manifest. The manager starts again before every run, because it remembers verdicts.

| Scenario | Rules | Manifests | Question |
|---|---|---|---|
| `six` | The first 6, for everything | 115 | Is it as good as [without a cluster](../2026-12-judge-engine/README.md)? |
| `wide` | All 40, for everything | 115 | What do many rules in one request change? Only pairs with a label are scored, the others are counted apart |
| `scoped` | All 40, with their scopes | 216 that a rule covers | How often is it wrong when used as intended? |
| `without-llm-50`, `without-llm-70` | Like `scoped` | 216 | What does the classifier do alone, with thresholds of 0.5 and 0.7? |
| `warn` | Like `scoped`, in `Audit` mode | 216 | How many violations get a warning in time? |
| `audit` | Like `scoped`, in `Audit` mode | 210 that are created | Do the reports agree with the labels? |

## What is known so far

From one run of `six` and `audit` with fake judges, on Kubernetes 1.37. The fake judges know the answers, so this says nothing about error rates:

- The API server accepts all 220 manifests, with strict validation of fields.
- Rejections, reports and calls to the judges were matched with the manifests, and all of them were as expected.
- Audit made 412 judgments: 210 for the objects of the evaluation, and 202 for others in the new cluster, such as its own ClusterRoles, which the RBAC rules cover too.
- The other scenarios haven't been run in a cluster, not even with fake judges.

## Limits

- One node, no Argo CD, Flux or Crossplane, and one user who sends one manifest at a time. Limits per user and behavior under load aren't tested.
- One author wrote the new manifests, the labels and 9 of the rules. Nobody else has checked the labels.
- Bare Pods aren't audited, because a quota keeps all Pods from starting.
