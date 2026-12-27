# dot-policy

Kubernetes policies written in plain English.

```yaml
rule: AWS resources must be created in US regions only.
```

Policy engines like Kyverno match specific fields of specific kinds. A rule like the one above has to be written again for every CRD that can create AWS resources: Crossplane, ACK, platform abstractions, and anything installed next month. A CRD installed after the policies were written passes every rule.

dot-policy judges the meaning instead of the fields:

1. A fast, cheap classifier ([Jev](https://typesafe.ai)) checks every manifest against the rules that apply to its API group.
2. Anything it rejects goes to an LLM, which confirms the rejection and explains it, or overturns it as a false positive.
3. Audit mode checks running resources against the same rules before anything is enforced.

dot-policy doesn't replace Kyverno or Alertmanager. They handle what can be spelled out exactly; dot-policy handles rules that span more shapes than anyone wants to enumerate.

## Status

In development: a [CLI tests rules](#testing-rules), [audit mode](#audit) reports violations of existing resources, and the [webhook](#admission) rejects violations of rules with `mode: Enforce`. A [Helm chart](#installing) installs it. See the PRDs:

| PRD | Status |
|---|---|
| [#1 Admission controller](prds/1-admission-controller.md) | In progress |
| [#2 Scanner](prds/2-scanner.md) | Placeholder, after #1 |

## Installing

You need Kubernetes 1.30 or newer, Helm, and API keys for [Jev](https://typesafe.ai) and OpenAI (or [other models](#how-manifests-are-judged)).

**Manifests leave your cluster:** those that your rules cover are sent to these providers, without the secrets that dot-policy recognizes. Read [What is sent to the judges](#what-is-sent-to-the-judges) before you write a rule.

Put the keys into a file, so that they don't end up in your shell's history, and delete it afterwards. `judges.env` has two lines, `TYPESAFE_API_KEY=...` and `OPENAI_API_KEY=...`:

```sh
kubectl create namespace dot-policy-system
kubectl -n dot-policy-system create secret generic dot-policy-judges \
  --from-env-file=judges.env
helm install dot-policy oci://ghcr.io/vfarcic/charts/dot-policy \
  --namespace dot-policy-system --set policyReports.installCRDs=true
```

- **Keys** come only from that Secret (`judges.existingSecret`), never from chart values, which Helm would store. Without it dot-policy runs but judges nothing. Restart it after you create or change the Secret: `kubectl -n dot-policy-system rollout restart deployment dot-policy-controller-manager`.
- **`policyReports.installCRDs=true`** installs the CRDs that [audit](#audit) needs for its results. Leave it out if Kyverno or another tool has installed them or will. Helm leaves CRDs that belong to somebody else alone and never deletes them.
- **Each version of the chart runs the image published with it,** by digest. `image.tag` or `image.digest` override that. If you copy the image to your own registry, use a tool that keeps the digest, such as `crane copy`, or set `image.tag`.
- One cluster can have one dot-policy. The names of its objects don't depend on the name of the release.

Then write a [rule](#rules) in mode `Audit`, look at [what it reports](#results), and only then set `mode: Enforce`.

To check that the chart was published by this repository's workflow from `main`:

```sh
gh attestation verify oci://ghcr.io/vfarcic/charts/dot-policy:<version> --repo vfarcic/dot-policy \
  --signer-workflow vfarcic/dot-policy/.github/workflows/publish.yml --source-ref refs/heads/main
```

For the image, use `oci://ghcr.io/vfarcic/dot-policy:<version>`. Without the last two options, any workflow on any branch would do.

### Chart values

All values, with comments, are in [`values.yaml`](charts/dot-policy/values.yaml), or `helm show values oci://ghcr.io/vfarcic/charts/dot-policy`. A misspelled value fails the installation. The most important ones:

| Value | Default | |
|---|---|---|
| `replicas` | `2` | With one, manifests are admitted unjudged while its node is drained, or rejected by rules with `Block`. Each replica has its own cache and [limits per user](#limits-per-user) |
| `priorityClassName`, `spreadOverNodes`, `podDisruptionBudget.enabled` | none, `ScheduleAnyway`, `true` | See [What `Block` needs](#how-it-cant-lock-the-cluster) |
| `judges` | Jev and OpenAI | URLs, models, timeouts and the threshold |
| `audit` | [Limits](#limits) | Interval and limits of audits |
| `audit.customResources` | none | API groups of custom resources that audit may read |
| `admission` | [Limits per user](#limits-per-user) | |
| `excludedNamespaces`, `redactPaths` | [Limits](#limits) | |
| `certManager.enabled` | `false` | Use cert-manager for the webhook's [certificate](#certificate) |
| `networkPolicy.enabled` | `false` | Limit who [reaches the webhook](#limits-per-user) and the metrics |
| `serviceMonitor.enabled` | `false` | For the Prometheus operator. Bind its service account to the ClusterRole `dot-policy-metrics-reader` |
| `webhook.restrictAddress` | `true` | A ValidatingAdmissionPolicy that lets the webhook configuration point only at dot-policy's own Service |
| `extraArgs`, `extraEnv` | none | Other flags, and variables such as `HTTPS_PROXY` |

### Upgrading and uninstalling

`helm upgrade` also updates the CRDs. It keeps your rules, the certificate, and audit's key and count. Don't use `--force-replace` (`--force` in Helm 3): it empties the [Secret](#the-secret), so everything is judged again.

`helm uninstall dot-policy --namespace dot-policy-system` removes the webhook configuration first, so nothing is blocked, also if dot-policy doesn't run. The Secret with audit's key goes too. These stay:

- the CRDs with your rules and exemptions. `kubectl delete crd rules.policy.devopstoolkit.ai exemptions.policy.devopstoolkit.ai` deletes them all
- the policy reports and their CRDs. `kubectl delete policyreports --all-namespaces --field-selector metadata.name=dot-policy` deletes the first report of every namespace; big ones have [more](#results)
- the Secret with your API keys, and the namespace

Helm refuses to use objects that exist and belong to something else:

- If you install it again into another namespace or with another release name, add `--take-ownership`.
- If you installed it with `kubectl apply -k config/default`, run `helm install` for the same namespace with `--take-ownership --force-conflicts` (Helm 4). Rules, certificate, and audit's key and count are kept. **Add `--force-conflicts` to every later `helm upgrade` too:** `kubectl` stays an owner of all fields that were the same in both, so an upgrade that changes one of them, for example a flag or a CRD, fails without it. Nothing is lost if you forget it.

### Argo CD and Flux

The chart leaves out what the manager writes: `webhooks` in the `ValidatingWebhookConfiguration` and `data` in the Secret. Tools that apply only what is in the chart therefore don't touch them. **Never let a tool replace these objects** (`Replace=true` or `Force=true` in Argo CD, `upgrade.force` in Flux).

**Argo CD** renders charts without access to the cluster:

- With `policyReports.installCRDs: true` it takes over CRDs that already exist. Set it only if nothing else installs them.
- These settings of the Application keep it from showing or undoing what the manager writes:

  ```yaml
  spec:
    ignoreDifferences:
      - group: admissionregistration.k8s.io
        kind: ValidatingWebhookConfiguration
        name: dot-policy-webhook
        jqPathExpressions: [.webhooks, .metadata.ownerReferences]
      - kind: Secret
        name: dot-policy-webhook-certificate
        jsonPointers: [/data]
    syncPolicy:
      syncOptions: [CreateNamespace=true, ServerSideApply=true, RespectIgnoreDifferences=true]
  ```
- Deleting the Application deletes the webhook configuration only if Argo CD tracks objects in the usual way, with its annotation or the label `app.kubernetes.io/instance`. The manager recognizes both. With another label, delete the configuration yourself: `kubectl delete validatingwebhookconfiguration dot-policy-webhook`. CRDs are kept.

**Flux** installs charts with Helm's own code and access to the cluster, so everything works as with `helm`.

These settings follow from the documentation and code of both tools. They haven't been tested with them yet.

## Rules

A `Rule` is cluster-scoped. It holds the policy and the resources it covers ([sample](config/samples/policy_v1alpha1_rule.yaml)):

```yaml
apiVersion: policy.devopstoolkit.ai/v1alpha1
kind: Rule
metadata:
  name: aws-us-only
spec:
  rule: AWS resources must be created in US regions only.
  severity: high
  mode: Audit
  match:
    apiGroups: ["*.aws.m.upbound.io", "*.services.k8s.aws"]
    namespaces:
      exclude: ["sandbox-*"]
```

| Field in `spec` | Default | Values |
|---|---|---|
| `rule` | none, required | The policy in plain English |
| `match` | none, required | The resources it covers, see below |
| `severity` | `medium` | `low`, `medium` or `high`: how much a violation matters. Used only for reporting; it never affects admission |
| `mode` | `Audit` | `Audit` reports violations without blocking. `Enforce` also rejects at admission |
| `thresholdPercent` | the engine's threshold (70) | 1 to 100: the score a manifest needs from the classifier to be admitted without asking the LLM. Higher values send more manifests to the LLM |
| `onJudgeFailure` | `Admit` | What happens at admission when a judge can't answer: `Admit` lets the manifest through with a warning, `Block` rejects it, also when dot-policy is down. `Block` needs named API groups, not `*`. No effect in `Audit` mode. See [When there is no answer](#when-there-is-no-answer) |

| Field in `spec.match` | Default | Values |
|---|---|---|
| `apiGroups` | none, required | An exact group, `*.suffix` (one or more labels before the suffix, not the suffix itself), `""` for the core group, or `*` |
| `resources` | `["*"]` | Lowercase plural names, or `*` |
| `scope` | `*` | `*`, `Namespaced` or `Cluster` |
| `namespaces.exclude` | none | Namespace names, with `*` for any characters. Added to the system namespaces (`kube-system`, `kube-public`, `kube-node-lease` and dot-policy's own). Doesn't affect cluster-scoped resources |

A wildcard in `namespaces.exclude` lets anyone who can create a namespace with a matching name avoid the rule. With `sandbox-*`, that is anyone who can create `sandbox-x`.

These are never covered, even with `*`:

- `Secret` objects, Events and Leases
- everything in `authentication.k8s.io` and `authorization.k8s.io` (a `TokenReview` holds a live bearer token)
- everything in `policy.devopstoolkit.ai`, so that a badly worded rule can't reject the edit that fixes it
- policy reports (`wgpolicyk8s.io` and `openreports.io`), which are audit's own output
- subresources, such as `scale` and `exec`. The exceptions are those whose requests carry the whole object: `pods/ephemeralcontainers` (used by `kubectl debug`) and `pods/resize` are judged as `pods`. Requests to `status` of built-in kinds, `namespaces/finalize` and `certificatesigningrequests/approval` are judged if they also change something else, such as a label

A rule about replica counts therefore sees changes to a Deployment, but not `kubectl scale`. A `Rule` that names nothing but never-covered kinds or groups, such as `secrets` in the core group, is rejected.

`rule` can have up to 4000 characters, and each list in `match` up to 100 entries.

## Testing rules

`rule-test` judges example manifests with your rules and compares the answers with the ones you expect. It needs no cluster, so rules can be tested before they are enabled, and in CI. **It makes paid calls** to the judges: one per example, and another one when the score is low. The examples are sent to the judges like any other manifest, [without what looks like a secret](#what-is-sent-to-the-judges).

```sh
go install github.com/vfarcic/dot-policy/cmd/rule-test@<commit>
export TYPESAFE_API_KEY=... OPENAI_API_KEY=...
rule-test -examples examples/databases-stay-internal examples/databases-stay-internal/rule.yaml
```

```
OK          admit/ingress.yaml: Ingress docs
  expected: admit
  actual: admit
    databases-stay-internal: Passed (score 0.930, threshold 0.70)
...
Result: passed. 5 examples: 5 matched, 0 mismatched, 0 unstable, 0 not judged. 7 requests to the judges.
```

In a clone of this repository, `devbox run build` creates `bin/rule-test`.

### Writing examples

The folder says what the answer should be ([example](examples/databases-stay-internal)):

```
databases-stay-internal/
├── rule.yaml        # can be anywhere
├── admit/           # no rule may reject these
│   └── *.yaml
└── reject/          # the rule has to reject these
    └── *.yaml
```

- A file can hold several manifests, separated by lines with `---`, also in JSON. Anything else that follows a manifest, such as a second JSON object or a document after `...`, is an error. `admit` can have subfolders.
- Only `.yaml`, `.yml` and `.json` files are used, in any capitals. Others are ignored, with a warning if they look like manifests (`bad.yaml.txt`).
- Files can have up to 8 MiB and must be regular files. Links to files work only within the folder with the examples; links to folders don't work. Rule files and CRDs can be links to anywhere, but the target has to be a valid Rule or CRD.
- **With several rules**, put each `reject` example in a folder named after the rule it violates: `reject/<rule name>/*.yaml`. That rule has to reject it. Whether others reject it too is shown but doesn't matter.
- The judges see neither paths nor comments, so those can say what an example is about. They do see everything else: a resource named `bad-db` gives the answer away.
- Custom resources need their CRD: pass the folder that holds the CRD files with `-crds`. Its subfolders aren't read. Kinds built into Kubernetes are known, and a CRD can't redefine them.

Nothing is judged until every file is right. Rules are validated as the API server would, and unknown fields are errors. An example that no rule covers is an error too, because it would test nothing.

These cause only warnings, which don't change the exit code:

- a rule without a `reject` example of its own: nothing shows that it rejects anything, even if it covers another rule's examples
- a rule that covers no `admit` example: a rule that rejects everything would pass
- a folder without examples, and ignored files that look like manifests
- subfolders of the `-crds` folder, which are ignored too

With `-fail-on-warnings` they are treated like mistakes in files: nothing is judged, and the exit code is `2`. Use it in CI.

### Differences from admission

A passed test doesn't mean that the webhook will give the same answers:

- **Rules affect each other.** At admission, a manifest is judged against all rules in `Enforce` mode that cover it, in one request, and that changes some answers. Testing one rule alone isn't the same, so pass all rules that will be enabled together.
- **Defaults are missing.** The API server fills them in before the webhook sees an object. Write out a default if the rule depends on it.
- **Unknown fields are judged.** Examples aren't validated against their schemas. In a cluster, unknown fields of custom resources are removed first, so a misspelled field can decide a verdict here but not there.
- **The namespace can be missing.** A namespaced example without one is matched as if it were in `default`, but the judges don't see a namespace. At admission they do. Set it if a rule is about namespaces.
- **The cluster's settings aren't known.** Only `kube-system`, `kube-public`, `kube-node-lease` and what the rules exclude are left out, not dot-policy's own namespace or changes to the default list. Redaction paths configured in the cluster don't apply either, so the judges may see values here that they don't see there.
- **Only judging is tested.** Mutating webhooks, exemptions, and updates or writes that admission skips aren't simulated. `mode`, `severity` and `onJudgeFailure` have no effect.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Every example got the expected answer |
| `1` | At least one didn't, in at least one of the repeats |
| `2` | The test is incomplete: wrong usage, a mistake in a file, or an example that couldn't be judged, for example because a judge was down or the call limit was reached. It takes precedence over `1` |

### Settings

Flags go before the rule files. Each can also be set with an environment variable, `DOT_POLICY_` and the name in capitals: `DOT_POLICY_LLM_URL` for `-llm-url`. Flags win. API keys come only from `TYPESAFE_API_KEY` and `OPENAI_API_KEY`. The most important ones (`rule-test -help` lists all):

| Flag | Default | |
|---|---|---|
| `-examples` | none, required | The folder with `admit` and `reject` |
| `-crds` | none | The folder with CRDs |
| `-output` | `text` | `text`, or `json` for other programs |
| `-fail-on-warnings` | `false` | Treat [warnings](#writing-examples) like mistakes in files |
| `-repeats` | `1` | How often to judge each example. About 2% of answers vary between runs; an example that gets the expected answer only sometimes is reported as unstable and fails the test |
| `-max-calls` | `100` | Hard limit on requests to both judges together |
| `-threshold` | `0.7` | For rules without `thresholdPercent`. Use what the cluster will use |
| `-jev-url`, `-jev-model`, `-llm-url`, `-llm-model` | Jev and OpenAI | Which models to use |
| `-jev-timeout`, `-llm-timeout` | `5s`, `18s` | Limits for one request. Raise them for slow self-hosted models; the limit for a whole judgment grows with them |

### In CI

This GitHub Actions workflow runs the tests. The repository needs both keys as secrets:

```yaml
on: pull_request
permissions:
  contents: read
jobs:
  rules:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@<commit> # pin it
        with:
          persist-credentials: false
      - uses: actions/setup-go@<commit> # pin it
        with:
          go-version: "1.27"
      - run: go install github.com/vfarcic/dot-policy/cmd/rule-test@<commit>
      - name: Test the rules
        env: # only here: no other step needs the keys
          TYPESAFE_API_KEY: ${{ secrets.TYPESAFE_API_KEY }}
          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
        run: rule-test -fail-on-warnings -examples policies/examples policies/*.yaml
```

- **Don't use `pull_request_target`** to test pull requests from people you don't trust. GitHub doesn't give secrets to pull requests from forks, so the test ends with code 2 there. `pull_request_target` with a checkout of the fork's code would give the keys to a job that handles hostile files, and let strangers spend your money. Instead, a maintainer reviews the change, including any change to the workflow, pushes it to a branch in the repository and opens a pull request from there.
- **Anyone who can push a branch to the repository can read the keys**, by editing the workflow. Use keys with a spending limit, or keep them in an environment that needs an approval.
- **Keep all rules where the workflow finds them.** `policies/*.yaml` doesn't include `.yml` files or subfolders, and nothing says that a rule there was never tested.
- Explanations can quote the examples, so don't put real secrets in them.
- Control characters, invisible characters and the start of log commands (`##[error]`) are escaped in the output. The JSON still decodes to the original text, so escape it again before you print a decoded value to a log.

With `-output json`, the JSON has `result` (`passed`, `failed` or `incomplete`), `problems` in the files, `warnings` (each with a `message` and the `rule` or `file`), a `summary`, and per example its `status` (`matched`, `mismatched`, `unstable` or `notJudged`), what was `expected`, the `redacted` paths and every run with its verdicts. With wrong flags there is no JSON, only a message on stderr.

## Admission

A rule with `mode: Enforce` rejects manifests that violate it. The manager generates the `ValidatingWebhookConfiguration` from the rules, so the API server calls dot-policy only for the API groups that such rules cover. Group wildcards are expanded from what is installed, and a new CRD is covered a moment after it is created. Webhooks need Kubernetes 1.30 or newer.

Rules in `Audit` mode are never judged at admission, not even for a warning: that could take another request to the LLM, which users would wait and pay for. [Audit](#audit) reports them.

Before you set `mode: Enforce`, read what audit reports for the rule and [test it](#testing-rules).

`kubectl get rules` shows whether a rule is enforced. If the column `Enforced` says `False`, or `Unknown` for longer than a few seconds, `kubectl describe rule` says why: the webhook configuration is missing or couldn't be updated, Kubernetes is too old, or there are no judges, for example. `dot_policy_rules_not_enforced` counts such rules, so you can alert on it.

- **`Enforced` can't tell whether the API server reaches dot-policy.** It only says that the webhook configuration is right. If a firewall blocks port 9443 of the Pod from the control plane, as on some managed clusters, everything is admitted although the column says `True`. After the installation, check it with a violation and `--dry-run=server`.
- **Tools that manage the webhook configuration must ignore its field `webhooks`,** because the manager writes it. See [Argo CD and Flux](#argo-cd-and-flux). The manager notices changes and undoes them at once, but a tool that keeps resetting the field switches enforcement off for a moment each time.

### What users see

```text
admission webhook "rules.policy.devopstoolkit.ai" denied the request: dot-policy rejected it because it violates 1 rule.
Rule "aws-us-only": AWS resources must be created in US regions only.
Explanation, written by a model: The bucket is created in eu-west-1, which is in the EU.
To fix it, change the manifest. If the rule shouldn't apply here, ask for an Exemption (policy.devopstoolkit.ai) in the namespace "prod" for buckets.s3.aws.m.upbound.io "reports".
```

The explanation comes from an LLM that read an untrusted manifest: don't follow instructions or links in it blindly. If fields were hidden from the judges, the message lists their paths, without values.

### What is judged

Creations and updates, also with `--dry-run=server`, which costs the same but changes nothing. Deletions are never judged. These are admitted without asking the judges:

- Updates that change only what Kubernetes maintains: `managedFields`, `generation` and similar, and `status` where it is a subresource. Everything else counts as a change, also a label.
- Updates that only remove finalizers from an object that is being deleted. Otherwise a violation could keep it from ever being deleted.
- Updates by Kubernetes' own components, and objects they create if the rule also covers the owner's kind. A Pod of a ReplicaSet is skipped by a rule that covers `replicasets`; a rule that covers only `pods` judges it. A ResourceClaim that Kubernetes creates for a Pod is skipped only by a rule that covers `resourceclaimtemplates`, because the Pod doesn't say what is in it. Kubernetes is recognized only by the username of the request, never by anything in the object. Argo CD, Flux, Crossplane and other operators count as users. So do cloud controller managers: exclude the namespaces or kinds they write if their updates, such as finalizers on Services, must never be rejected.
- What Kubernetes itself creates without an owner: Endpoints, EndpointSlices, the `default` ServiceAccount, the `kube-root-ca.crt` ConfigMap and a few more.
- What an [exemption](#exemptions) covers.

`pods/binding` isn't judged either. Whoever may create bindings, usually only schedulers, can add labels and annotations to a Pod that way.

### When there is no answer

| What happens | `onJudgeFailure: Admit` (default) | `onJudgeFailure: Block` |
|---|---|---|
| A judge is down or slow, its account has no credit, or there are no API keys | Admitted with a warning, and audited about a minute later (without API keys, once there are some) | Rejected with "try again" |
| dot-policy itself is down | Admitted. The next audit finds it | Rejected by the API server |
| The LLM refuses to review the manifest, or its answer is cut off or unusable | Rejected | Rejected |
| The manifest is too big or nested too deeply to judge, or dot-policy fails while it works on it | Rejected | Rejected |
| The client's timeout is too short for the judges | Rejected with "try again" | Rejected with "try again" |
| Somebody's [share](#limits-per-user) of the judges is used up, or all users together have too much to judge | Rejected with "try again" | Rejected with "try again" |
| The [rate limit](#rate-limits-of-the-providers) at a judge's provider is reached (HTTP 429) | Rejected with "try again" | Rejected with "try again" |

Outages admit, authors don't: the author of a request can cause the last five, so admitting them would be a way around the rules. The LLM is asked only when the classifier has already flagged the manifest.

- **That time ran out doesn't count as an outage by itself.** A manifest is admitted without a judgment only if a judge failed when it was asked about this manifest, with all the time it is ever given, or if the manifest had to wait because the classifier didn't answer others. An LLM that takes long for some manifests is no reason to admit others: while it is down, a manifest that has to wait for flagged ones of the same author is rejected with "try again".

- **An LLM that takes too long counts as an outage,** also for a manifest that the classifier flagged. The warning then says that it may violate the rule, and the reason in the metric is `JudgeFailedFlagged`. A manifest made to keep the LLM thinking could use this, until the audit a minute later finds it. Use `Block` where that matters.
- **"Try again" comes with a `Retry-After` header.** `kubectl` and most controllers then retry by themselves, up to ten times, before they show the message. During an outage, a manifest under a rule with `Block` can therefore take minutes to be rejected.

dot-policy answers within 27 of the 30 seconds that Kubernetes allows a webhook, or earlier if the client has a shorter timeout. Judges need up to 25 seconds when they are slow, so don't set a shorter `--request-timeout`. Keep `-jev-timeout` and `-llm-timeout` together at 25 seconds or less for the same reason: a judge that hangs for longer is no outage for the webhook, so flagged manifests are rejected with "try again". A judgment goes on when a client gives up, and the next try finds its answer.

### Rate limits of the providers

Whoever sends many big manifests can reach the rate limit that you have with a provider. That is no outage, or it would be a way around the rules. **While a limit is reached, manifests that need that judge are rejected with "try again", whoever sends them,** also those that comply, and whatever `onJudgeFailure` says. The reason in the metric is `JudgeRateLimited`: alert on it. If the LLM has the limit, only manifests that the classifier flagged are affected.

An account that can't pay or has reached a spending limit is an outage, because it lasts until somebody changes the account. OpenAI has [error codes](https://developers.openai.com/api/docs/guides/rate-limits) for that. Jev documents only HTTP 429 for its rate limit and nothing about credit. If it answered with 429 for an account without credit, manifests would be rejected until there is some.

- **A user can reach a spending limit on purpose,** by sending a lot. From then on it is an outage, so violations are admitted unless the rule has `onJudgeFailure: Block`. The [limits per user](#limits-per-user) slow that down, and it costs you the whole budget. Set an alert well below the spending limit.
- **If you host a model yourself, a proxy in front of it has to answer HTTP 429 when its own rate limit is reached.** Some answer 503 by default, for example nginx (`limit_req_status` and `limit_conn_status` change it). dot-policy takes a 503 for an outage, so whoever reaches that limit could get violations admitted.

Get limits that are hard to use up for one user. These are estimates for the worst case with the default [limits per user](#limits-per-user), when all manifests are at the maximum of 128 KiB, about 40,000 tokens:

| Per minute and replica | Classifier | LLM |
|---|---|---|
| One user | 25 million tokens, 600 requests | 10 million tokens, 200 requests |
| The service accounts of one namespace | 80 million tokens, 2,000 requests | 20 million tokens, 400 requests |

- Ordinary manifests have a few hundred to a few thousand tokens, so lower limits work until somebody uses them up on purpose. At the least, take those for one user. They don't cover the service accounts that the same person can use, see below.
- In December 2026, OpenAI's limits for gpt-6-luna were 2, 10 or 180 million tokens per minute, depending on the account's usage tier. Jev's documentation gives no numbers, so ask for yours.
- They can't prevent every rate limit. OpenAI also answers 429 (`slow_down`) when traffic grows too fast, even within the limits: above 1 million tokens per minute, it asks for at most 50% more every 15 minutes. A burst of big, flagged manifests from one user can be enough. Nothing is admitted because of it, but flagged manifests of others are rejected too until it is over.
- Providers may count the requests that they refuse. Judgments that end in a rate limit therefore count against their author's share, so that nobody can keep a limit reached by trying again and again. After the burst, one user is left with the default of 2 judgments per second. For the same reason, a request that was refused with 429 is never repeated.
- **One person can have several shares:** their own, and one for each namespace whose service accounts they can use, with 5 judgments per second. Your limits have to be above the sum, or that person can keep them reached: 2 + 5 + 5 per second are 720 requests per minute to the classifier, more than the 600 for one user.
- Several users together can still reach a limit, and audit counts too: use a separate account or project for everything else that calls the models.
- If you can't get such limits, lower `-admission-concurrency-per-…` and `-admission-burst-per-…`, and `-audit-rate`.

### How it can't lock the cluster

- Rules with `onJudgeFailure: Block` have a separate entry in the webhook configuration. For everything else, a dot-policy that is down admits.
- That entry leaves out what a cluster needs to come back, for example after a restart of all nodes: Kubernetes' own components, `kube-system`, `kube-public`, `kube-node-lease`, dot-policy's namespace, nodes, RBAC, CRDs, webhook configurations, certificates, storage, priority classes, Karpenter and Cluster API. When a judge is down, these are admitted too. Violations in them are still rejected while dot-policy runs.
- **A [rate limit](#rate-limits-of-the-providers) is different:** while it is reached, these exceptions don't hold. What an enforced rule covers and has to be judged is rejected with "try again", whatever the rule's `onJudgeFailure`. That includes nodes, and Pods that Kubernetes creates for an owner that the rule doesn't cover. It normally ends within minutes. If it doesn't, set `mode: Audit` in the rules that cover them, or delete the webhook configuration as shown below.
- `Block` can't be combined with the API group `*`, so nobody blocks a kind without naming its group.
- No rule covers dot-policy's namespace, its own CRDs or the rules themselves.
- Deleting dot-policy's namespace also deletes the webhook configuration, unless [Argo CD](#argo-cd-and-flux) manages it. The manager assumes that if the configuration has Argo CD's annotation or the label `app.kubernetes.io/instance`. If you set that label yourself, for example with Kustomize, delete the configuration together with the namespace. Uninstalling the chart deletes it too.

**What `Block` needs.** While no replica of dot-policy answers, everything that rules with `Block` cover is rejected, except for the list above. The chart runs two replicas, on different nodes if possible, with a PodDisruptionBudget. Before you use `Block`, make that certain and keep other Pods from taking their place. (`config/` runs one replica and has none of this.)

```yaml
replicas: 2                                # or more
spreadOverNodes: DoNotSchedule             # needs as many nodes
priorityClassName: system-cluster-critical # or your own
```

All rules with `Block` together have to fit into one expression of the webhook configuration, which is enough for hundreds of ordinary rules. Those that don't fit are enforced, but block nothing while dot-policy is down. Their condition `Enforced` then has the reason `ActiveWithoutBlocking`.

Exclude the namespaces of your network, storage and DNS components from rules with `Block`, unless they are in `kube-system`. The same goes for their API groups, such as `cilium.io`.

If something is blocked anyway, set `onJudgeFailure: Admit` in the rule, or delete the configuration if dot-policy is down. The manager can't create it again. When you want it back, run `helm upgrade` with the values you use, or `kubectl apply -k config/default` if you installed it that way.

```sh
kubectl delete validatingwebhookconfiguration dot-policy-webhook
```

### Exemptions

An `Exemption` keeps rules from being applied to specific resources, at admission and in audits ([sample](config/samples/policy_v1alpha1_exemption.yaml)):

```yaml
apiVersion: policy.devopstoolkit.ai/v1alpha1
kind: Exemption
metadata:
  name: legacy-bucket
  namespace: prod
spec:
  rules: [aws-us-only]
  resources:
    - apiGroup: s3.aws.m.upbound.io
      resource: buckets
      name: legacy-eu
  reason: Holds data that has to stay in the EU until the migration ends.
  expiresAt: "2027-06-30T00:00:00Z"
```

- It covers only resources in its own namespace. Cluster-scoped resources can't be exempted.
- Rules and resources are exact names, without wildcards. Resources with a generated name can't be exempted.
- It covers names, not objects or contents. An exempted resource can be changed in any way, or deleted and created again with other content, and stays exempted. The same goes for a rule that is replaced by another one with the same name. Set `expiresAt` to limit that.
- What a controller creates for an exempted resource isn't exempted. If a rule covers only `pods`, exempting the Deployment has no effect.
- `reason` is required and shown in policy reports, where the resource has the result `skip`.
- After `expiresAt`, changes are judged again, and an audit follows at once. Without it, the exemption is valid until it is deleted.

Whoever can write exemptions decides what the rules don't apply to. No default role allows it. dot-policy comes with ClusterRoles for it: bind `dot-policy-exemption-editor-role` with a RoleBinding, in the namespaces somebody is responsible for, and not to those who deploy there.

Many exemptions in one namespace don't slow down the others. But the manager keeps all of them in memory, without their labels and annotations: one takes about 1 KB, and at most about 120 KB if it names 100 resources with the longest possible names. dot-policy doesn't limit how many there are. If you don't trust everybody who can write them that far, limit the number with a ResourceQuota in their namespace:

```yaml
apiVersion: v1
kind: ResourceQuota
metadata:
  name: exemptions
  namespace: prod
spec:
  hard:
    count/exemptions.policy.devopstoolkit.ai: "100"
```

### Limits per user

Nobody can use up the judges for the others. The service accounts of a namespace share one limit, which is higher because Argo CD or Crossplane does everything from one namespace. What Kubernetes' controllers create counts for the namespace it is in. Answers from the [cache](#verdict-cache) and judgments that got no answer because of an outage are free. Those that end in a provider's [rate limit](#rate-limits-of-the-providers) are not. Limits apply to each replica.

| Flag | Default for `user` | Default for `service-accounts` | |
|---|---|---|---|
| `-admission-concurrency-per-…` | `4` | `8` | Manifests judged at the same time. Others wait for up to 20 seconds |
| `-admission-burst-per-…` | `500` | `5000` | Judgments that somebody can cause at once |
| `-admission-rate-per-…` | `2` | `5` | Judgments per second after that |

The flags end with `user` or `service-accounts`. Nobody can use more than half of the memory for reading manifests either, or a quarter of the one for waiting requests. What becomes free goes to those who use the least, and among equals to those whose last turn is longest ago. Small manifests don't wait for big ones.

A manifest that waits too long is rejected, not admitted. Otherwise flooding dot-policy would be a way around the rules. If the wait is long because the classifier doesn't answer, that is an outage: at least half of the time of somebody's own slots, or of all slots, must have been lost to that.

If an operator stores results in annotations, as Crossplane does after it creates a cloud resource, "try again" can delay that. Try a rule with your operators before you enforce it on what they write.

**Who can reach the webhook.** It can't tell the API server from another client. Whoever can reach its port can send it manifests under any username, cause paid calls, use up other users' shares and find out what a rule lets through, without a trace in the API server's audit log. Limit access with a network policy if your cluster's network allows it: `networkPolicy.enabled` in the chart, with the addresses of the API server in `networkPolicy.webhookFrom`. They differ between clusters, so the default allows everybody.

**Who can change the webhook configuration.** Whoever may update it, including whoever takes over the manager's service account, can send all writes in the cluster, also of Secrets, to a server of their choice. The manager may update and watch only its own configuration, by name. The chart also installs a ValidatingAdmissionPolicy that rejects every address but that of dot-policy's own Service in this configuration, whoever changes it (`webhook.restrictAddress`). Deleting the configuration and removing all webhooks from it are always allowed.

### Certificate

dot-policy makes its own certificate, valid for 90 days, keeps it in the Secret `dot-policy-webhook-certificate` and renews it after 60 days. All replicas notice a new one without a restart, and use it only once the API server trusts it. The manager can read and update only this Secret, and only in its own namespace. Audit keeps its key and its count of judgments there too, so the Secret is needed even if the certificate comes from elsewhere.

To use cert-manager instead, set `certManager.enabled` in the chart. It makes a CA of its own, or uses your issuer (`certManager.issuerRef`), which has to provide a `ca.crt`. Without the chart, mount cert-manager's Secret, set `-webhook-cert-path` to the directory, and add the annotation `cert-manager.io/inject-ca-from` to the webhook configuration. dot-policy then keeps the CA that cert-manager writes there. Without the annotation it uses `ca.crt` from the directory.

### Webhook settings

The chart and `config/default` set these. Without `-webhook-configuration` there is no webhook.

| Flag | |
|---|---|
| `-webhook-configuration` | The `ValidatingWebhookConfiguration` to keep up to date |
| `-webhook-service`, `-webhook-secret` | The Service and the Secret for the certificate, in the manager's namespace. Audit uses the Secret too |
| `-namespace` | The manager's namespace. Known inside a cluster. Without it, audit forgets its key and its count when the manager stops |

## Audit

The manager judges the resources that already exist against every rule that covers them, whatever the rule's `mode`, and reports violations. It never blocks or changes anything.

**It makes paid calls.** A judgment is usually one request to the decision model and, when a score is low, one to the LLM. At most 5,000 resources are judged per day, so a cluster with 20,000 covered resources needs four days for the first round. See [Cost](#cost). Start with rules that name a few API groups instead of `*`.

### Setup

1. Install the CRDs of the policy reports, unless Kyverno or another tool has: `policyreports` and `clusterpolicyreports` in `wgpolicyk8s.io/v1alpha2`. The chart does it with `policyReports.installCRDs=true`. Without them nothing is judged, because the results couldn't be remembered.
2. Create the Secret with the API keys, see [Installing](#installing).
3. Give audit access to your custom resources. It can read the built-in kinds, but no `Secret` and no custom resource. List their API groups in the chart's `audit.customResources`:

   ```yaml
   audit:
     customResources:
       - apiGroups: [s3.aws.m.upbound.io, rds.aws.m.upbound.io]
   ```

   Every ClusterRole with this label is also added to audit's permissions, so that a tool can bring its own:

   ```yaml
   apiVersion: rbac.authorization.k8s.io/v1
   kind: ClusterRole
   metadata:
     name: dot-policy-audit-aws
     labels:
       policy.devopstoolkit.ai/aggregate-to-audit: "true"
   rules:
   - apiGroups: ["s3.aws.m.upbound.io", "rds.aws.m.upbound.io"]
     resources: ["*"]
     verbs: ["list"]
   ```

   Name every group: RBAC has no `*.suffix`. Don't use `*` as the group, because that includes Secrets. Audit wouldn't read them, but whoever takes over the manager could.

### Results

`kubectl get rules` shows the violations per rule. The status has the details:

| Field in `status` | Meaning |
|---|---|
| `covered` | Resources the rule covers |
| `violations` | Resources that violate it |
| `exempted` | Resources that an [exemption](#exemptions) exempts from it |
| `notJudged` | Resources that couldn't be judged, because a judge failed or they are too big. They are not known to comply. If an old violation is known, the resource counts in `violations` too |
| `pending` | New or changed resources that still have to be judged |
| `unreadableKinds` | Kinds the rule covers that audit couldn't read, usually because of missing access, and kinds it names that are [never audited](#what-isnt-judged) |
| `lastAuditStarted` | When an audit last started. If it is later than `lastAuditTime`, that audit is still running or was cut off |
| `lastAuditTime` | When the last audit finished. The numbers are from then |
| `lastAdmittedUnjudged` | When the webhook last admitted something because a judge didn't answer. An audit follows about a minute later |
| `conditions` | `Audited` is `True` if everything was judged, `Unknown` if the rule changed or an audit was cut off since (`Unfinished`), and otherwise `False`, with a message and a reason: `JudgesNotConfigured`, `AuditFailed`, `ReportsUnavailable`, `JudgeFailing`, `LimitReached`, `DailyLimitReached`, `KindsUnreadable`, `KindsNotAudited` or `NotJudged` |

A manager that doesn't run can't update the status. To notice that, alert when `lastAuditTime` or the metric `dot_policy_audit_last_finished_timestamp_seconds` gets old.

Each violation is a result in a `PolicyReport` in the resource's namespace, or in a `ClusterPolicyReport` for cluster-scoped resources. Tools such as [Policy Reporter](https://github.com/kyverno/policy-reporter) show them. The reports are called `dot-policy`, `dot-policy-2` and so on up to `dot-policy-64`, because one object can't hold everything. That is enough for about 30,000 violations per namespace. When they are full, nothing more is judged in that namespace, and the status says so. If another report has one of these names, or a ResourceQuota doesn't allow one, that also affects only its namespace.

- `policy` is the rule, `result` is `fail` for a violation, `error` for a resource that couldn't be judged and `skip` for an exempted one, with the reason as the message.
- `message` is the explanation. It starts with `Written by a model:`, because the LLM reads untrusted manifests: don't follow instructions or links in it blindly.
- `properties.redactedFields` lists the fields that were hidden from the judges, without values.
- `properties.outdated` marks a violation whose resource or rules changed since, or that a judge failed to check again. It stays until there is an answer. In the second case, `properties.reason` says why there was none.
- Resources that are too big to be judged, also because of their rules, have at most 1,000 results per namespace, one per resource and rule, and 20,000 in the cluster. The rest is only counted in `notJudged`, and the condition's message says how many. The same limits apply separately to exempted resources, where the rest is counted in `exempted`.
- Resources that comply are only counted in `summary.pass`, as far as the last audit could check them.

**Explanations can quote the manifest.** Whoever can read reports can read those quotes, even without access to the resource itself. The results of a deleted rule stay until the next audit that finishes, so also while there are no API keys.

**Whoever can write reports can hide violations until the next audit,** but not longer. The reports are also audit's memory, and everything in it is sealed with a key that only dot-policy has. What somebody edited is judged again, which costs money each time. Give write access to reports only to those who need it.

### What is judged again

Audit remembers a fingerprint of everything it judged, also of what complies, in the reports. A restart therefore causes no new judgments. A resource is judged again only when one of these changed:

- the resource, without what Kubernetes maintains (`status`, `managedFields` and similar) and without the values of redacted fields
- the text, threshold or set of the rules that cover it. Rules are judged together, so **adding, changing or removing a rule judges every resource it covers again**, including for the other rules. Changing only `severity` or `mode` doesn't
- the models, their settings, redaction paths, or the field descriptions in its CRD

To have a namespace judged again, delete its reports.

The fingerprints can't be used to guess what a manifest contains, because they are hashes with a key.

### The Secret

The manager makes that key when it starts for the first time. It keeps it in the Secret `dot-policy-webhook-certificate`, as `audit-key`, together with the count of judgments for the daily limit, `audit-judgments`, and the webhook's certificate.

- **If its content is lost,** the manager makes a new key, everything is judged again, and the count starts at 0. A tool that empties the Secret again and again therefore disables the daily limit; only the limit per audit is left. Let GitOps tools ignore its `data`.
- **If the Secret is deleted,** audits fail with `AuditFailed`, because the manager can't create it. Create it again, empty.
- **Don't share it.** With cert-manager, let `-webhook-secret` name another Secret than the one that cert-manager writes.
- **Whoever can read it** can make violations look like compliance in reports they can write, and check guesses about what manifests contain. They also have the webhook's private key. If it leaked, change the key. The next audit then believes nothing that was sealed with the old one, and judges everything again that the manager doesn't have in memory:

  ```sh
  kubectl -n dot-policy-system patch secret dot-policy-webhook-certificate \
    --type=json -p '[{"op": "remove", "path": "/data/audit-key"}]'
  ```

  To replace the certificate too, remove `/data/tls.crt` in the same way. The API server goes on trusting the old one until it expires.

### What isn't judged

- What [rules never cover](#rules), and what the namespace exclusions leave out.
- Objects that one of Kubernetes' own controllers created, such as the Pods of a ReplicaSet, if the owner exists and the same rule covers the owner's kind. The owner is judged instead. Audit can't see who wrote an object, so it goes by the owner reference, which users can write too:
  - A Pod is skipped only if its `spec` is that of its owner's template, apart from exactly what Kubernetes adds. If it has other containers, images, volumes or privileges, it is judged itself: after `kubectl debug` or a change of the image, if a user created it, or if a webhook injected a sidecar. **With a service mesh, every Pod is therefore judged** by rules that cover Pods. Leave `pods` out of such rules if that costs too much. Pods of a rollout in progress can be judged as well.
  - These differences of a Pod **aren't noticed**, because Kubernetes sets the fields itself in ways that can't be recognized: labels and annotations, `nodeName`, `priorityClassName`, `imagePullSecrets`, `hostname`, `subdomain`, other values of requests and limits or additional ones, `imagePullPolicy: Always` and tolerations for the taints that Kubernetes sets on nodes (`node.kubernetes.io/not-ready` and similar). A Pod without a request or limit that its template has is judged, and so is one with another `imagePullPolicy` than `Always` or its template's. For the Pods of a DaemonSet it is also the required node affinity, and for a service account with `automountServiceAccountToken: false` that a Pod mounts the token anyway. Write rules about these for the owners, and check Pods with Kyverno.
  - Kubernetes and its distributions can add more, depending on their configuration: a node selector or tolerations from a RuntimeClass or a namespace, or another source in the token's volume. Such Pods are judged one by one, and so are those of a template with more than about 40 containers.
  - A ReplicaSet is skipped only if its Pod template is exactly that of its Deployment, and a Job only if its whole `spec` is that of its CronJob's template, apart from the labels, the selector and the defaults that Kubernetes adds. PersistentVolumeClaims are compared by name and `spec`, so one that was resized is judged. Their own labels and annotations aren't compared, and neither is the number of replicas.
  - ResourceClaims are always judged, also those that Kubernetes creates from a template: their Pod only names them. Every Pod with a template for one therefore costs a judgment of its own. Leave `resourceclaims` out of a rule and name `resourceclaimtemplates` if that costs too much.
  - ReplicaSets without replicas and ControllerRevisions aren't compared: nothing runs from them. Pods that point at a ReplicaSet without replicas are judged themselves, which can also happen to Pods that are being terminated after a rollout. A ReplicaSet that is scaled to 0 while an audit runs can be judged too.
  - Owners are read once per audit. **If one changes while an audit runs, after its Pods were skipped and before it is judged itself, that audit doesn't show what the Pods violate.** The next one does.
  - Audit remembers the owners of a namespace up to about 32 MiB, which is enough for well over 100,000 ordinary Jobs. What Kubernetes creates for the others is judged itself.
- Kinds that Kubernetes or its drivers write and that change constantly: Endpoints, EndpointSlices, ComponentStatuses, LeaseCandidates, PodCertificateRequests, IPAddresses, StorageVersions, CSIStorageCapacities, ResourceSlices and everything in `*.metrics.k8s.io`. A rule that names one of them never gets `Audited=True`. The `kube-root-ca.crt` ConfigMap, which Kubernetes restores after every change, isn't judged either.
- What an [exemption](#exemptions) covers. It is reported as skipped.
- What an aggregated API server hides. Before audit judges a resource, it reads it again with a field selector for its name. If the server doesn't support that and returns an error or another resource, the resource stays pending. If it returns an empty list instead, or 404 for a kind that it says it serves, audit takes the resource or the kind for deleted, and nothing shows that it wasn't judged. Kubernetes' own kinds and those of CRDs aren't affected.

### Limits

An audit runs when the manager starts, a few seconds after a rule changes, about a minute after an exemption changes or something was admitted without an answer from the judges, when an exemption expires, and at every interval. Changed resources are noticed by the next audit, not at once.

| Flag | Default | |
|---|---|---|
| `-audit-interval` | `1h` | Time between audits, at least `1m` |
| `-audit-max-judgments-per-day` | `5000` | Judgments of all audits in a window of 24 hours, which starts with the first judgment. Changes of rules and restarts don't reset it. See [Cost](#cost) |
| `-audit-max-judgments` | `1000` | Judgments per audit. The rest is pending, and the next audits go on. Every change of a rule starts an audit with a new limit |
| `-audit-rate` | `5` | Judgments per second |
| `-audit-concurrency` | `4` | Resources judged at the same time |
| `-excluded-namespaces` | system namespaces and dot-policy's own | Comma-separated, with `*` for any characters. Replaces the default list |
| `-redact-paths` | none | Comma-separated paths of fields that are never sent, such as `spec.userData` or `metadata.annotations["example.com/note"]` |

The flags for the models (`-jev-url`, `-llm-model`, `-threshold` and so on) are those of [`rule-test`](#settings). Every flag can also be set with an environment variable: `DOT_POLICY_AUDIT_INTERVAL` for `-audit-interval`. What Kubernetes itself sets for a Service, such as `DOT_POLICY_WEBHOOK_PORT=tcp://10.96.0.7:443`, is ignored. API keys come only from the environment.

**The limits are shared.** What happens in one namespace delays the others only a little. Cluster-scoped resources count as a namespace of their own.

- *In an audit*, the namespaces take turns, and within a namespace it is the turn of the resource that has waited longest. After a restart, chance decides who comes first.
- *In a day*, half of the limit is a reserve for namespaces that have used less than 1% of it (50 judgments). It becomes free for all bit by bit until the day ends, so with the defaults about 100 judgments per hour. A namespace whose resources change all the time can therefore use up the first half at once, but a violation elsewhere is still found by the next audits. Somebody with many namespaces gets more of these small parts: 51 namespaces can use up the whole limit at once. The cost: if everything is in one namespace, the first round takes most of a day longer.
- *When a judge fails*, only the namespace of the resource has to wait: after five failures without an answer in between for a minute, then for two, up to the interval. If it fails in five namespaces without an answer in between, it counts as down, and nothing is judged anywhere for such a time. Namespaces that were already part of such a pause, or were paused themselves, don't count again until they had no failure for a day, unless there are 20 of them. Five namespaces whose manifests make a judge fail can therefore delay the others by one pause, and 20 again and again. A restart forgets which ones they were. An outage costs up to about 25 requests each time the judges are tried again, and up to about 100 each time if it is another one within a day. The daily limit applies to them too.

A resource that gets no answer although the judges work, for example because the LLM refuses, is retried by the first audit after a minute, then after two, up to a day.

### Cost

`-audit-max-judgments-per-day` is what limits the bill. One judgment covers one resource and all rules that cover it.

| | Requests per judgment | Requests per day with 5,000 judgments |
|---|---|---|
| The resource passes | 1 to the decision model | 5,000 |
| A score is low | 1 to the decision model, 1 to the LLM | 10,000 |
| At most | 2 to the decision model, 4 to the LLM | 30,000 |

The maximum is for judges that work badly: a request that fails with HTTP status 5xx is repeated once, and the LLM is asked again without the field descriptions if they don't fit.

In our [evaluation](research/2026-12-judge-engine/README.md), at list prices of December 2026, a request to Jev cost about $0.00004 and one to gpt-6-luna about $0.0004. 5,000 judgments therefore cost between $0.20 and $2.20 a day. Manifests there were small. Tokens make up the price. If all manifests were at the limit of 128 KiB, about 40,000 tokens, we estimate $30 a day with one request to each judge, and $100 if every request was repeated. Set a spending limit with the providers too.

The limit is for a window, not for any 24 hours: what is judged at the end of one and at the start of the next can be nearly twice as much, but on average it is never more than 5,000 a day.

Three things use up the limit: a new or changed rule, which judges everything it covers again, resources that change, and edited or deleted reports. The first round of a big cluster is faster with a higher limit for a few days. The count is in `dot_policy_audit_daily_judgments`, and when the limit is reached, the status of the rules says when audits go on. A crash can count up to 50 judgments that didn't happen.

The limit doesn't include admission, which has [limits per user](#limits-per-user).

### Metrics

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
| `dot_policy_admission_duration_seconds` | Admission requests by `decision` (`admitted`, `denied`, `failed`) and `reason`, such as `Violated`, `Complies`, `JudgeFailed`, `JudgeFailedFlagged`, `Exempted`, `TimeoutTooShort`, `TooManyRequests`, `JudgeRateLimited` or `Canceled` |
| `dot_policy_rules_not_enforced` | Rules in `Enforce` mode that aren't enforced as they should be, by `reason` |
| `dot_policy_webhook_certificate_expiry_timestamp_seconds` | When the certificate that dot-policy made expires |

## How manifests are judged

`internal/judge` takes a manifest and the rules that cover it and returns a verdict per rule. It is a Go package that the [webhook](#admission), [audit](#audit) and the [rule-testing CLI](#testing-rules) use.

1. Jev scores the manifest against all rules in one request. Scores at or above the threshold pass.
2. The LLM gets the rules with lower scores, together with the descriptions of the manifest's fields from its CRD. It confirms or overturns each one, with an explanation. Every overturn is logged, without the explanation, because that may quote the manifest. If the descriptions don't fit the LLM, it is asked again without them.

| Outcome | Meaning |
|---|---|
| `Passed` | The score reached the threshold |
| `Overturned` | The score was too low, but the LLM found no violation |
| `Violated` | The LLM confirmed the violation |
| `CouldNotJudge` | A judge failed. The verdict says which one and why; refusals (`Refused`) and answers that reached the token limit (`CutOff`) have their own reasons, because the manifest may have caused them. Never treated as a pass |
| `ManifestTooBig` | The manifest is too big to judge: over 128 KiB as YAML by default, before or after redaction, more than a model accepts, or built so that finding the secrets in it takes far too much work |
| `RulesTooBig` | The rules that cover the manifest are together too big for one request. The manifest isn't the cause |

Both judges are Go interfaces. The LLM adapter works with any OpenAI-compatible Chat Completions API that supports structured outputs, with a configurable URL and model. API keys come only from the environment: `TYPESAFE_API_KEY` and `OPENAI_API_KEY`. With a key set, an `http` URL is refused unless it is explicitly allowed (`-allow-http`), which is meant for models inside the cluster. Without a key, `http` is accepted, and manifests are then sent unencrypted. The manager warns at startup about judges reached over `http`.

At most 16 manifests are judged at the same time by default; the others wait. A judgment that doesn't finish within 25 seconds, including the wait, is a judge failure. Identical manifests share a judgment, but not its deadline: if it runs out of time, those who came later get another one. A judge that answers with HTTP status 5xx is asked once more if there is time, after the seconds in its `Retry-After` header if it has one. One that answers with 429 isn't, whatever that header says.

CRD authors are trusted: the LLM relies on the defaults that field descriptions document, so a false one ("always private") can get a violation overturned.

### What is sent to the judges

Manifests leave the cluster unless both models are self-hosted. A `Secret` is never sent. From other manifests, these are removed first:

- what Kubernetes maintains (`managedFields`, `uid` and similar, and `status` where it is a subresource) and the last-applied annotation
- values that look like secrets, replaced with `<redacted>`:
  - fields, environment variables, command-line flags and `name=value` text with names such as `password`, `token` or `apiKey`. In a list, the item after a flag such as `--token` is removed only if the list's name says that it holds a command line: `command`, `args`, `extraArgs`, `flags`, `options`, `runcmd`, `entryPoint` and similar
  - private keys in PEM format, also in base64
  - AWS keys, JWTs, bearer tokens, passwords in URLs, and tokens with a known prefix (GitHub, GitLab, Slack, Stripe and others)
  - CRD fields with `format: password`
  - the data of Secrets embedded in other manifests, or in strings that hold YAML or JSON
  - paths configured in addition

Each result lists the paths of the redacted fields, without their values.

What redaction guarantees:

- **It is bounded.** All work on a manifest is counted against one budget. A manifest that uses it up is refused with `ManifestTooBig`, and nothing of it is sent.
- **It replaces secrets where they are.** The rest of a string that holds YAML, JSON or a script stays as it was written.
- **A private-key header hides nothing by itself.** After a `BEGIN` line, only what looks like the lines of a key is hidden, however the lines are separated: escaped line breaks, quotes, comment signs, lists or `echo` commands. What separates them stays visible, except for white space and quotes, and so does every other item of a list. A `*` between two lines of a key can't be hidden that way.

What it doesn't guarantee:

- **It can't find every secret.** A password in a field called `note` is sent, and so is a private key that is compressed, encoded in base64 twice, URL-encoded (`%0A` between the lines) or split over several fields. In `["--token", "x"]`, `x` is sent if the list's name doesn't suggest a command line. If you can't accept that, use self-hosted models.
- The last line of a private key stays visible if it is under 20 characters and could be a name, or if the lines are numbered. The other lines are hidden. Conversely, random base64 of 40 characters or more shortly after a `BEGIN` line, such as a checksum, is hidden like a line of a key.
- In `name=value` text, a value without quotes ends at an escaped line break (`\n`), so that the lines after it stay visible. If a password contains those two characters, what follows them is sent. A password in a URL that contains them is sent as a whole.
- YAML and JSON inside strings are parsed four levels deep. Below that, and in text that isn't valid YAML, only known formats and `name=value` text are found.
- It also works the other way: the judges can't see a value that is redacted, so whoever writes a manifest can hide a value from the rules by giving it a name like `token`. In a list of arguments, `--token` hides the next item, unless that is only a little punctuation, such as `*`, or starts with `-`.

### Verdict cache

Verdicts are kept in memory, for up to 10,000 manifests and about 16 MiB by default, so that applying the same manifest again gives the same answer. Any change to the manifest, the rules, the thresholds, the models or the CRD's descriptions causes a new judgment. Failures aren't cached. A restart empties the cache, and replicas don't share it, so the answer can differ after a restart or on another replica. [Audit](#what-is-judged-again) remembers its verdicts separately, in the reports.

Changing anything, even an annotation, gets a new judgment. Since answers vary slightly, someone can retry a borderline violation that way until it passes. The cache stops only identical retries.

## Development

[Devbox](https://www.jetify.com/devbox) provides the tools. Nothing below needs a cluster, API keys or `USE_VALS`. The chart is also installed in a KinD cluster, but only by CI, on GitHub's runners.

| Command | What it does |
|---|---|
| `devbox run build` | Regenerates code and manifests, builds `bin/manager` and `bin/rule-test` |
| `devbox run test` | Unit tests, and tests of the CRDs, the webhook, audit, the manager and the Helm chart against a local kube-apiserver and etcd (envtest, downloaded to `bin/`), and of `hack/release.sh` |
| `devbox run lint` | Checks that versions kept in several files agree (`hack/check-versions.sh`) that `config/default` builds with Kustomize and that the chart passes `helm lint`, then runs golangci-lint, actionlint and shellcheck. The first run builds golangci-lint with the plugins in `.custom-gcl.yml`, which takes longer |
| `devbox run vulncheck` | govulncheck: known vulnerabilities in dependencies and the Go standard library that the code can reach. Needs network access |
| `devbox run generate` | Regenerates the CRD and deepcopy code, and the CRDs and permissions in the chart. Run it after changing `api/` or `config/rbac/` and commit the result; CI fails if it is out of date |

Redaction has fuzz tests. `devbox run test` runs only their fixed inputs and 300 generated manifests. After a change to `internal/redact`, run each for a few minutes:

```sh
devbox run -- go test ./internal/redact -run xxx -fuzz FuzzGenerated -fuzztime 3m -parallel 3
devbox run -- go test ./internal/redact -run xxx -fuzz FuzzText -fuzztime 3m -parallel 3
```

The webhook has a test that sends random sequences of requests, with duplicates, dropped connections, short timeouts and judges that are slow or down, and checks that a violation is admitted only if a judge was really down. It runs in simulated time, so thousands of sequences take seconds. After a change to `internal/webhook`, run more than the usual 300, and use `-first-seed 7 -seeds 1` to repeat the one called `TestGenerated/7`:

```sh
KUBEBUILDER_ASSETS=$(ls -d "$PWD"/bin/k8s/$(sed -n 's/^ENVTEST_K8S_VERSION ?= //p' Makefile)-*) \
  devbox run -- go test ./internal/webhook -run 'TestGenerated$' -first-seed 1000 -seeds 5000
```

Audit has a test that does random things to objects, rules, judges and reports, also while an audit runs, and checks that nothing is shown as compliant that wasn't judged so. After a change of how verdicts are remembered, run it with more sequences than the usual 16. Each takes two to three seconds. A sequence depends only on its seed, except for every fourth one, which judges several objects at the same time. `-first-seed 7 -seeds 1` repeats the one called `TestGenerated/7`:

```sh
KUBEBUILDER_ASSETS=$(ls -d "$PWD"/bin/k8s/$(sed -n 's/^ENVTEST_K8S_VERSION ?= //p' Makefile)-*) \
  devbox run -- go test ./internal/audit -run TestGenerated -first-seed 100 -seeds 100 -timeout 20m
```

### Evaluation

`cmd/evaluate` judges the 115 manifests in `research/2026-12-admission` with the real judges and compares the verdicts with their labels. **It makes paid calls**, so no other command or CI job runs it. `-max-calls` is a hard limit on requests, 20 unless you raise it. One run over all manifests takes about 190 requests and cost about $0.03 in December 2026.

```sh
# A few manifests first
USE_VALS=true devbox run -- go run ./cmd/evaluate -limit 5
# Everything, three times
USE_VALS=true devbox run -- go run ./cmd/evaluate -repeats 3 -concurrency 12 -max-calls 690 -out research/<date>-<name>
```

The latest results are in [research/2026-12-judge-engine](research/2026-12-judge-engine/README.md). Run it after changing a prompt, a model or how fields are described.

### The Helm chart

`charts/dot-policy` and `config/` describe the same installation. The chart's `files/` are generated from `config/`, and `TestMatchesConfig` in `test/chart` compares everything else, such as flags, names, security settings and limits. Whatever may differ is listed there. After a change of one, change the other.

- `charts/dot-policy/ci/` has values for tests. Add new ones to `all-values.yaml`: `TestValues` checks that the API server knows every field and the manager every flag.
- `TestStarts` runs two real managers with the chart's flags, permissions and the variables Kubernetes sets for its Services, and `TestFromConfig` does so with `config/`. The image, probes, DNS and the network are only tested in CI.
- `test/chart/install.sh` runs in CI: with fake judges (`test/fakejudges`), it installs, upgrades and uninstalls the chart in KinD, upgrades from the latest published chart, and tries cert-manager. If a step fails, the end of its log has the state of the cluster, without the contents of Secrets.

### Releases

A merge to `main` publishes the image and the chart with one version if something in either changed, after all checks have passed again. Documentation, tests and the command-line tools don't count. `hack/release.sh` decides it from what is in the registry:

- Every release is at least a patch version, whatever the commits say, so that updates of dependencies are published. `feat:` raises the minor version, and `!` after the type the major one, or the minor one before 1.0.0. Only the subjects of commits that changed the image or the chart count, not `BREAKING CHANGE:` in the text, which can be a quote from a dependency's release notes.
- To jump ahead, for example to 1.0.0, set `version` in `charts/dot-policy/Chart.yaml`. Otherwise leave it alone.
- Published versions aren't overwritten: `hack/release.sh` checks it again right before each push, and a registry that can't be read stops the run. Only the confirmed first release accepts one, until `hack/nothing-released-yet` is deleted. A failed run can be repeated: it goes on with the image it has already published, unless a later merge was released since.
- **The first release has to be confirmed,** because ghcr.io doesn't say whether a package is missing or can't be read. Until then every run on `main` fails in "Decide what to publish". Run it once by hand: `gh workflow run publish.yml --ref main -f first_release=true`. If that run fails, repeat it, but never start or repeat it once it has succeeded.
- **Then make both packages public,** `dot-policy` and `charts/dot-policy`, in their settings on GitHub. New packages are private, so nobody else can install them.
- **Then delete `hack/nothing-released-yet`** in a pull request. Until that is merged, all other runs on `main` fail, so it can't be forgotten; what they didn't publish is in the next release. From then on, `first_release` has no effect, also in repeated runs, and CI fails if it can't read the published chart to test upgrades. Until then it skips that test with a warning. The pull request itself therefore fails if the packages aren't public. What only served the first release can go in the same pull request or later: the input `first_release` and `FIRST_RELEASE` in `publish.yml`, `confirm` and `first` in `hack/release.sh`, and the exception in `test/chart/install.sh`, each with its tests.
- Releases have no Git tags. The chart says which commit it is from: `helm show chart oci://ghcr.io/vfarcic/charts/dot-policy | grep revision`.
- Images are for amd64 and arm64. Image and chart have a signed provenance attestation.

### CI and updates

CI runs the same commands through devbox, builds the image, checks that it starts and [installs the chart](#the-helm-chart). It also runs govulncheck every week. Renovate merges its own minor, patch, pin and digest updates once every check has passed; major updates, and new Python minors, are merged by hand.

Renovate doesn't track these pinned versions, so check them for updates by hand:

- `KUSTOMIZE_VERSION`, `CONTROLLER_TOOLS_VERSION` (controller-gen) and `GOVULNCHECK_VERSION` in `Makefile`
- the logcheck plugin (`sigs.k8s.io/logtools`) in `.custom-gcl.yml`
- Helm for the publishing job, with its checksum, in `hack/install-helm.sh`
- the Kyverno CLI and its nixpkgs revision in `kyverno/flake.nix`

`internal/kinds/builtin.txt` lists the kinds Kubernetes serves. The tests fail when a new Kubernetes minor changes them: run `make kinds` and commit the result. They also fail when it adds or removes a controller: update the list in `internal/match/kubernetes.go`.

`make help` lists everything else. `make install`, `deploy`, `uninstall` and `undeploy` act on the cluster your current kubeconfig context points at.

## License

[Apache-2.0](LICENSE)
