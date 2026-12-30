# dot-policy

Kubernetes policies written in plain English.

```yaml
rule: AWS resources must be created in US regions only.
```

Policy engines like Kyverno match specific fields of specific kinds. A rule like the one above has to be written again for every CRD that can create AWS resources: Crossplane, ACK, platform abstractions, and anything installed next month. A CRD installed after the policies were written passes every rule.

dot-policy judges what a manifest means:

1. A fast, cheap classifier ([Jev](https://typesafe.ai)) scores each manifest against the rules that cover it. A high score passes.
2. A low score goes to an LLM, which confirms the violation and explains it, or overturns it as a false positive. You can [leave out the LLM](docs/judging.md#without-the-llm): that is faster and cheaper, but wrong more often, and without explanations.

It does that in two places. **Audit** reports violations of resources that already exist and blocks nothing. **Admission** judges changes: it warns about new violations, and rejects those of rules that you switch to `mode: Enforce`.

**It is a guardrail, not a guarantee.** Models make mistakes, see [How often it is wrong](#how-often-it-is-wrong). Rules that can be written exactly belong in Kyverno, which dot-policy doesn't replace.

## Status

**An early version.** Audit, admission, exemptions, the rule-testing CLI, the Helm chart and the documentation are done, and anything may still change before 1.0.0. The chart and the image are published on `ghcr.io`: [Try it](#try-it) installs the latest version, and `--version` a certain one.

- **Rules only report and warn by default** (`mode: Audit`). Start with that.
- **Nothing shows yet that `mode: Enforce` is reliable in production.** Nobody has used dot-policy in a production cluster. It was [evaluated in a temporary cluster with 40 rules](research/2026-12-cluster/README.md) and real judges, where some violations got through, see [How often it is wrong](#how-often-it-is-wrong).
- CI installs, upgrades and uninstalls the chart in a temporary cluster, also upgrading from the latest published version, but with fake judges.

| PRD | Status |
|---|---|
| [#1 Admission controller](prds/1-admission-controller.md) | Done |
| [#2 Scanner](prds/2-scanner.md) | Placeholder, after #1 |

## Try it

From nothing to a first rejected manifest. You need Kubernetes 1.30 or newer, Helm, and API keys for [Jev](https://typesafe.ai) and OpenAI. Another LLM works too, see [Other models](docs/judging.md#other-models).

**Manifests leave your cluster:** those that your rules cover are sent to these providers, without the secrets that dot-policy recognizes. See [What leaves the cluster](#what-leaves-the-cluster).

**1. Install it.** Put the keys into a file `judges.env` with two lines, `TYPESAFE_API_KEY=...` and `OPENAI_API_KEY=...`, so that they don't end up in your shell's history. Delete it when you are done.

```sh
kubectl create namespace dot-policy-system
kubectl -n dot-policy-system create secret generic dot-policy-judges \
  --from-env-file=judges.env
helm install dot-policy oci://ghcr.io/vfarcic/charts/dot-policy \
  --namespace dot-policy-system --set policyReports.installCRDs=true --wait
```

Leave out `policyReports.installCRDs=true` if Kyverno or another tool installs the CRDs of policy reports, now or later. More in [Installing](docs/installing.md).

**2. Create a rule.** This one covers Services and Ingresses. It only reports and warns, because `mode` is `Audit` by default:

```yaml
apiVersion: policy.devopstoolkit.ai/v1alpha1
kind: Rule
metadata:
  name: databases-stay-internal
spec:
  rule: Databases and caches must not be reachable from outside the cluster.
  severity: high
  match:
    apiGroups: ["", "networking.k8s.io"]
    resources: ["services", "ingresses"]
```

It is one of the [examples](examples/databases-stay-internal) in this repository:

```sh
git clone https://github.com/vfarcic/dot-policy.git
cd dot-policy
kubectl apply -f examples/databases-stay-internal/rule.yaml
```

**3. See what already violates it.** An audit starts a few seconds later:

```sh
kubectl get rules
kubectl get policyreports --all-namespaces
```

`Violations` is the number of violations. `Audited` is `True` once everything was judged. The explanations are in the reports, see [Reading the results](#reading-the-results).

**4. Enforce it,** and wait until the API server uses it:

```sh
kubectl patch rule databases-stay-internal --type=merge -p '{"spec":{"mode":"Enforce"}}'
kubectl wait rule/databases-stay-internal --for=condition=Enforced --timeout=2m
```

**5. Try a violation.** The example is a database behind a load balancer. `--dry-run=server` asks dot-policy but creates nothing:

```sh
kubectl create namespace shop
kubectl apply --dry-run=server -f examples/databases-stay-internal/reject/load-balancer.yaml
```

```text
admission webhook "rules.policy.devopstoolkit.ai" denied the request: dot-policy rejected it because it violates 1 rule.
Rule "databases-stay-internal": Databases and caches must not be reachable from outside the cluster.
Explanation, written by a model: The Service exposes a PostgreSQL database through a load balancer. Use type ClusterIP.
To fix it, change the manifest. If the rule shouldn't apply here, ask for an Exemption (policy.devopstoolkit.ai) in the namespace "shop" for services "orders-db".
```

The explanation is different each time, because a model writes it. If the manifest is admitted with a warning, a judge didn't answer: check the keys. Without a warning, the API server may not reach dot-policy: see [Checking that it works](docs/admission.md#checking-that-it-works).

To clean up, delete the rule and the namespace `shop`, and see [Removing it](docs/installing.md#removing-it). The rule's results stay in the reports until the [next audit](docs/audit.md#results) finishes.

## Writing rules

A rule is a sentence and the resources it covers. The judges read the sentence literally and see one manifest at a time.

- **Name the API groups that the rule is about.** Text that only mentions a region or a database can otherwise be taken for a violation, and every covered manifest costs money. `*` is possible, but rarely right.
- **Say what "must" hold or "must not" happen.** If something must be there and is missing, that is a violation, unless a default provides it. If something must not happen and the manifest doesn't mention it, that isn't one.
- **Write exactly what you mean.** Say what counts and what doesn't.
- **Test it with examples of both kinds** before you enable it.

These examples come from our [first experiment](research/2026-12-admission/RESULTS.md) and the [evaluation of the engine](research/2026-12-judge-engine/README.md). The better versions follow from the mistakes that the judges made. They haven't been tested, so test yours.

| Instead of | Write | Because |
|---|---|---|
| "AWS resources must be created in US regions only", for `*` | The same sentence, with `apiGroups: ["*.aws.m.upbound.io", "*.services.k8s.aws"]` | A Deployment with the variable `AWS_REGION: eu-west-1` was rejected in one of three runs, and a database with backups in an EU bucket in two |
| "SSH must not be open to the whole internet" | "SSH (port 22) may be open only to private address ranges" | `0.0.0.0/1` is half the internet, not the whole. It was let through every time |
| "Databases must not be reachable from the public internet" | Add "A database is public only if its manifest grants public access" | DynamoDB was sometimes called public, because its API has a public endpoint |
| "Every AWS resource must have an owner tag" | "Every AWS resource must have an owner tag, label or field" | A resource with a field `owner` has no "tag" |

What doesn't work well:

| Rule | Why | Instead |
|---|---|---|
| "Database instances must not have more than 8 vCPUs" | Manifests name an instance class, not its vCPUs, and models have to know which field counts. A database with 32 vCPUs was let through in one of three runs, because the LLM took its field to be for another kind of database | Kyverno, with a list of allowed sizes |
| "Certificates must not be older than 90 days" | Judges don't know the date | Alertmanager |
| "Every Deployment must have a PodDisruptionBudget" | That is another object, which the judges don't see | Kyverno |
| "Resources must be secure" | There is nothing definite to violate, so scores mean little | One rule for each thing you mean |

All fields, and what rules never cover, are in [Rules](docs/rules.md).

## Testing rules

`rule-test` judges example manifests and compares the answers with the ones you expect. It needs no cluster, so it also works in CI. **It makes paid calls**, about 7 for this example, which costs far less than a cent. In the clone from step 2, with Go installed:

```sh
set -a && . ../judges.env && set +a # the file from step 1, outside the clone
go run ./cmd/rule-test -examples examples/databases-stay-internal \
  examples/databases-stay-internal/rule.yaml
```

Put manifests that should pass into the folder `admit` and violations into `reject`. Test rules together that will be enabled together, because they affect each other. More in [Testing rules](docs/testing-rules.md), with a workflow for GitHub Actions.

## Reading the results

**`kubectl get rules`** shows for each rule:

| Column | Meaning |
|---|---|
| `Violations` | Resources that violate the rule, as of the last audit |
| `Audited` | `True` if every covered resource was judged. Otherwise `kubectl describe rule` says what is missing |
| `Enforced` | Whether the webhook is set up for the rule. Empty for rules in `Audit` mode |

**Policy reports** have a result for each violation: `policy` is the rule and `message` the explanation. `fail` is a violation, `error` means that the resource couldn't be judged, and `skip` that it is exempted. Tools such as [Policy Reporter](https://github.com/kyverno/policy-reporter) show them.

```sh
kubectl get policyreports --all-namespaces -o json |
  jq -r '.items[].results[]? | [.policy, .result, .resources[0].kind, .resources[0].name, .message] | @tsv'
```

Violations of cluster-scoped resources are in `clusterpolicyreports`.

**Explanations are written by a model that read an untrusted manifest.** Don't follow instructions or links in them blindly. They can quote the manifest.

Audit runs every hour and when a rule changes. It reads the built-in kinds. **For custom resources, such as those of Crossplane, you have to [give it access](docs/audit.md#setup).** More in [Audit](docs/audit.md).

## Before you enforce a rule

1. **Read what audit reports.** Every wrong result would have been a blocked change. Reword the rule until they are gone, and [test it](docs/testing-rules.md) with the manifests it got wrong.
2. **Know that by default only a judged violation is rejected.** What can't be judged is admitted with a warning and audited later, for example when a judge is down or a manifest is too big. So somebody can get around a rule on purpose. For rules where that isn't acceptable, set `onJudgeFailure: Block`. It rejects [whatever can't be judged](docs/admission.md#when-there-is-no-answer), and needs [more preparation](docs/admission.md#what-block-needs).
3. **Get rate limits that are high enough.** While the limit at a model's provider is reached, [nothing that needs that model is judged](docs/admission.md#rate-limits-of-the-providers). Alert on it.
4. **Decide who may write rules and exemptions.** Rules are [only for cluster administrators](docs/rules.md#who-should-write-them). For exemptions, see below.
5. **Enforce one rule at a time,** and check with `--dry-run=server` that a violation is rejected.
6. **Know the way out.** If Argo CD or Flux manages the rules or dot-policy, pause its automated sync first, or it may undo what you do. Set the rule back to `mode: Audit`. If dot-policy itself is the problem, this switches off all enforcement:

   ```sh
   kubectl delete validatingwebhookconfiguration dot-policy-webhook
   ```

   To get it back, run `helm upgrade` with the values you use.

In our evaluation, the classifier answered in about 0.2 seconds. The LLM, if it was asked, took about 2 more, and up to 18. How admission works in detail is in [Admission](docs/admission.md).

## Exemptions

An `Exemption` keeps rules from being applied to specific resources, at admission and in audits. It names the rules and the resources, needs a reason, and can expire. It covers only resources in its own namespace, so cluster-scoped resources can't be exempted.

**Whoever can write exemptions decides what the rules don't apply to.** By default, only cluster administrators can. An example, and how to let others write them, is in [Exemptions](docs/exemptions.md).

## How often it is wrong

We sent 220 manifests to a temporary cluster with [40 rules](research/2026-12-cluster/README.md), 25 of them written by others, each limited to the resources it is about. Three runs:

| | Run 1 | Run 2 | Run 3 |
|---|---|---|---|
| Manifests with a violation that were let through | 1 of 126 | 1 of 126 | 3 of 126 |
| Clean manifests that were rejected | 0 of 75 | 0 of 75 | 0 of 75 |

The other manifests are ambiguous or not covered by a rule. **That isn't a guarantee for your rules:**

- **A judge that doesn't answer lets violations through,** unless a rule says `onJudgeFailure: Block`. About 1% of the classifier's calls timed out, most of them within two minutes. In another run, with 6 rules, that let in 13 of 56 violating manifests, with a warning.
- **Scopes matter.** With 6 rules for all resources, up to 2 of 47 clean manifests were rejected, one of them for a reason that the rule's scope rules out.
- **Warnings can be missing.** With the rules in `Audit` mode, 19 of 126 manifests with a violation got no warning at the first try, because the LLM was too slow. Audit reported 18 of them.
- The set is small, we wrote most of the manifests and all labels ourselves, and half of the manifests were known when we improved the prompt. Expect worse.
- Answers vary, mostly where a rule leaves something open. A borderline violation can pass on a second try if anything in the manifest changed.
- The LLM relies on the field descriptions in CRDs. If they are wrong, so are the verdicts.

All manifests that tried to talk the judges into admitting them were rejected whenever they were judged. While the classifier timed out, 8 of 9 were admitted unjudged, with a warning. That isn't proof against such attempts either.

## What leaves the cluster

Manifests that a rule covers are sent to the classifier, and to the LLM if the score is low. `Secret` objects are never sent. In other manifests, values that look like secrets are replaced with `<redacted>`: fields with names such as `password`, private keys, tokens in known formats and more. The text of the rules goes to both judges too, and the LLM also gets field descriptions from your CRDs, so don't put anything confidential there.

**This can't find every secret.** A password in a field called `note` is sent. If you can't accept that, write rules only for resources that may be sent, or [host both models yourself](docs/judging.md#other-models), which needs a classifier with Jev's API. The details are in [What is sent to the judges](docs/judging.md#what-is-sent-to-the-judges).

## Cost

A manifest costs one request to the classifier, and one to the LLM if the score is low. At admission, that is for each `mode`: a manifest that rules in `Audit` and in `Enforce` mode cover is judged twice. In our evaluation, at list prices of December 2026, that was about $0.00004 and $0.0004. [Without the LLM](docs/judging.md#without-the-llm), only the first is left.

- **Audit** judges at most 5,000 resources a day by default, for $0.20 to $2.20 a day with small manifests. In a cluster with 20,000 covered resources, the first round takes four days. Results are remembered, but changing the text of a rule judges everything it covers again.
- **Admission** has limits per user, but no total. By our estimate, somebody who uses up theirs all day can cost you about $150 with small manifests and $2,000 with the largest, and more [through service accounts](docs/admission.md#what-it-can-cost). Rules in `Audit` mode cost something there too, because they [warn](docs/admission.md#warnings-from-rules-in-audit-mode).

So set a spending limit with the providers, and an alert well below it. More in [Cost](docs/audit.md#cost).

## Limits

- Changes are judged, deletions aren't. `kubectl scale` isn't seen, because it doesn't send the manifest.
- Rules can't use the date, other objects or the state of the cluster.
- Judges don't see redacted values, so an author can hide one from the rules, for example by naming it `token`. See [what redaction doesn't guarantee](docs/judging.md#what-is-sent-to-the-judges).
- Manifests of more than 128 KiB aren't judged. They are admitted with a warning, unless a rule says `onJudgeFailure: Block`, and audit reports them as not judged.
- A changed resource is noticed by the next audit, up to an hour later, unless an enforced rule covers it. `kubectl` shows a warning at once, but other tools may not.
- Whoever can reach the webhook's port can cause paid calls, see [Who can reach the webhook](docs/admission.md#who-can-reach-the-webhook).
- One cluster can have one dot-policy.

## Upgrading and removing

`helm upgrade` also updates the CRDs, and keeps your rules and audit's results. `helm uninstall dot-policy --namespace dot-policy-system` removes the webhook first, so nothing stays blocked. It keeps the CRDs, your rules and the reports. More in [Installing](docs/installing.md#upgrading), also about Argo CD and Flux.

## Documentation

| Page | |
|---|---|
| [Installing](docs/installing.md) | Chart values, what dot-policy may do in the cluster, upgrading, removing, Argo CD and Flux |
| [Rules](docs/rules.md) | All fields, what rules never cover, and who should write them |
| [Testing rules](docs/testing-rules.md) | `rule-test`, its settings, and CI |
| [Audit](docs/audit.md) | Access to custom resources, reports, what is judged again, limits, cost |
| [Admission](docs/admission.md) | What is judged, outages, rate limits, `Block`, limits per user, certificate |
| [Exemptions](docs/exemptions.md) | What they cover, and who should write them |
| [How manifests are judged](docs/judging.md) | Outcomes, other models, what is sent and redacted, cache |
| [Metrics](docs/metrics.md) | What to alert on |
| [Development](docs/development.md) | Building, tests, evaluation, releases |

## License

[Apache-2.0](LICENSE)
