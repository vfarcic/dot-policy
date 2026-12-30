# Admission

A rule with `mode: Enforce` rejects manifests that violate it. The manager generates the `ValidatingWebhookConfiguration` from the rules, so the API server calls dot-policy only for the API groups that such rules cover. Group wildcards are expanded from what is installed, and a new CRD is covered a moment after it is created.

A rule with `mode: Audit` never rejects anything. Whoever applies a manifest that violates it sees a [warning](#warnings-from-rules-in-audit-mode), and [audit](audit.md) reports it.

What to do before you enforce a rule is in the [README](../README.md#before-you-enforce-a-rule).

## Checking that it works

`kubectl get rules` shows whether a rule is enforced. If the column `Enforced` says `False`, or `Unknown` for longer than a few seconds, `kubectl describe rule` says why: the webhook configuration is missing or couldn't be updated, Kubernetes is too old, or there are no judges, for example. `dot_policy_rules_not_enforced` counts such rules, so you can alert on it.

- **`Enforced` can't tell whether the API server reaches dot-policy.** It only says that the webhook configuration is right. If a firewall blocks port 9443 of the Pod from the control plane, as on some managed clusters, everything is admitted although the column says `True`. After the installation, check with a violation and `--dry-run=server` that it is rejected, as in [Try it](../README.md#try-it).
- **Tools that manage the webhook configuration must ignore its field `webhooks`,** because the manager writes it. See [Argo CD and Flux](installing.md#argo-cd-and-flux). The manager notices changes and undoes them at once, but a tool that keeps resetting the field switches enforcement off for a moment each time.

## What users see

```text
admission webhook "rules.policy.devopstoolkit.ai" denied the request: dot-policy rejected it because it violates 1 rule.
Rule "aws-us-only": AWS resources must be created in US regions only.
Explanation, written by a model: The bucket is created in eu-west-1, which is in the EU.
To fix it, change the manifest. If the rule shouldn't apply here, ask for an Exemption (policy.devopstoolkit.ai) in the namespace "prod" for buckets.s3.aws.m.upbound.io "reports".
```

The explanation comes from an LLM that read an untrusted manifest: don't follow instructions or links in it blindly. [Without the LLM](judging.md#without-the-llm), there is no explanation. If fields were hidden from the judges, the message lists their paths, without values.

## Warnings from rules in `Audit` mode

```text
Warning: dot-policy: violates rule "aws-us-only" (not enforced). A model explains: The bucket is created in eu-west-1, which is in the EU.
bucket.s3.aws.m.upbound.io/reports created
```

So you see what a rule would reject before you enforce it. It is a service, not a guarantee:

- **`kubectl` shows warnings, but users of Argo CD or Flux may not see them.** The [reports](audit.md) have all violations, so they still matter.
- **Rules in `Audit` mode never reject, whatever goes wrong and whatever `onJudgeFailure` says.** If they can't be judged, there is just no warning.
- **They don't change the answer of enforced rules.** They have an entry of their own in the webhook configuration, `warnings.policy.devopstoolkit.ai`, and are judged in requests of their own. In audits, all rules that cover a resource are judged together, so audit can come to another result.
- **They can delay a manifest,** usually by about 2 seconds and at most by about 4, if the classifier flags it for a rule in `Audit` mode and the LLM has to be asked. That is also so if enforced rules cover it and have already answered, even with a rejection: the API server asks for both at the same time, but waits for all answers. While the classifier is slow, every manifest that such a rule covers can wait up to about 4 seconds, flagged or not. A judgment that takes longer goes on, and the warning comes with the next try. In [our evaluation](../research/2026-12-cluster/README.md#warnings), 19 of 126 manifests with a violation got no warning at the first try. A second one wasn't tested. If no replica of dot-policy can be reached, requests can take 5 seconds longer until one can.
- **Enforcement comes first.** The judgments count against the author's [share](#limits-per-user), but only while more than half of its burst is left. With a burst of 1 (`-admission-burst-per-…`), there are no warnings at all. At most 2 per share and 8 in all run at the same time, apart from those for enforcement. What finds no place isn't judged, and nothing is for a minute after a provider's [rate limit](#rate-limits-of-the-providers) was reached.
- **They cost something:** one request to the classifier for each manifest they cover, and one to the LLM if the score is low, also if an enforced rule covers it too. See [What it can cost](#what-it-can-cost).
- Exemptions, redaction, the cache and [what isn't judged](#what-is-judged) are the same as for enforced rules. What Kubernetes' own components write is never judged for a warning.

Each rule has up to two warnings of about 240 characters, and only the first five rules are explained. Kubernetes shortens longer ones. The explanation comes from an LLM that read an untrusted manifest, like that of a rejection.

## What is judged

Creations and updates, also with `--dry-run=server`, which costs the same but changes nothing. Deletions are never judged. These are admitted without asking the judges:

- Updates that change only what Kubernetes maintains: `managedFields`, `generation` and similar, and `status` where it is a subresource. Everything else counts as a change, also a label.
- Updates that only remove finalizers from an object that is being deleted. Otherwise a violation could keep it from ever being deleted.
- Updates by Kubernetes' own components, and objects they create if the rule also covers the owner's kind. A Pod of a ReplicaSet is skipped by a rule that covers `replicasets`; a rule that covers only `pods` judges it. A ResourceClaim that Kubernetes creates for a Pod is skipped only by a rule that covers `resourceclaimtemplates`, because the Pod doesn't say what is in it. Kubernetes is recognized only by the username of the request, never by anything in the object. Argo CD, Flux, Crossplane and other operators count as users. So do cloud controller managers: exclude the namespaces or kinds they write if their updates, such as finalizers on Services, must never be rejected.
- What Kubernetes itself creates without an owner: Endpoints, EndpointSlices, the `default` ServiceAccount, the `kube-root-ca.crt` ConfigMap and a few more.
- What an [exemption](exemptions.md) covers.

`pods/binding` isn't judged either. Whoever may create bindings, usually only schedulers, can add labels and annotations to a Pod that way.

## When there is no answer

**By default, only a violation that the judges found is rejected.** Whatever they couldn't judge is admitted, with a warning that says so and why. A rule with `onJudgeFailure: Block` rejects it instead:

| Why it couldn't be judged | `onJudgeFailure: Admit` (default) | `onJudgeFailure: Block` |
|---|---|---|
| A judge is down or too slow | Admitted with a warning | Rejected with "try again" |
| A judge refuses every request: a wrong key or model name, or an account without credit | Admitted with a warning | Rejected with "try again" |
| There are no API keys | Admitted with a warning | Rejected with "try again" |
| The [rate limit](#rate-limits-of-the-providers) at a judge's provider is reached (HTTP 429) | Admitted with a warning | Rejected with "try again" |
| Somebody's [share](#limits-per-user) of the judges is used up, or there is too much to judge or no memory for the request | Admitted with a warning | Rejected with "try again" |
| The client's timeout is too short for the judges | Admitted with a warning | Rejected with "try again" |
| The manifest is too big or nested too deeply | Admitted with a warning | Rejected |
| The LLM refuses to review the manifest, or a judge's answer is cut off or unusable | Admitted with a warning | Rejected |
| The rules that cover the manifest are together [too big](rules.md#fields) | Admitted with a warning | Rejected |
| dot-policy fails while it works on the manifest | Admitted with a warning | Rejected |
| dot-policy is down | Admitted without a warning | Rejected by the API server |

**So by default, whoever wants to can get around a rule,** for example with a manifest that is too big, a timeout that is too short, or a text that the LLM refuses to read. Use `Block` for rules where that isn't acceptable, and prepare [what it needs](#what-block-needs). If several rules cover a manifest, one violation rejects it, and so does one rule with `Block` that couldn't be judged.

- **An audit follows** a minute after something was admitted without being judged, and then at most one every five minutes while it goes on. It finds the violations, also in what came in while dot-policy was down. The exception is a request that dot-policy couldn't connect with any rule, because it was unreadable or the rules couldn't be listed: only the next regular audit finds its violations, by default within an hour. What audit can't judge either, such as a manifest that is too big, stays visible as `error` in the [reports](audit.md) and in `notJudged` of the rule. [Audit's limits](audit.md#limits) apply.
- **The warning says if the classifier had already flagged the manifest,** so that it may violate the rule. The reason in the metric is then `JudgeFailedFlagged` if the LLM was down or too slow. It never quotes the manifest.
- **"Try again" comes with a `Retry-After` header.** `kubectl` and most controllers then retry by themselves, up to ten times, before they show the message. During an outage, a manifest under a rule with `Block` can therefore take minutes to be rejected.

dot-policy answers within 27 of the 30 seconds that Kubernetes allows a webhook, or earlier if the client has a shorter timeout. Judges need up to 25 seconds when they are slow, so don't set a shorter `--request-timeout`. Keep `-jev-timeout` and `-llm-timeout` together at 25 seconds or less for the same reason. A judgment goes on when a client gives up, and the next try finds its answer.

## Rate limits of the providers

Whoever sends many big manifests can reach the rate limit that you have with a provider. **While it is reached, manifests that need that judge can't be judged, whoever sends them:** they are admitted with a warning, or rejected with "try again" by a rule with `Block`. If the LLM has the limit, only manifests that the classifier flagged are affected. The reason in the metric is `JudgeRateLimited`: alert on it.

- **An account that can't pay or has reached a spending limit** has the same effect, but until somebody changes the account. A user can cause that on purpose by sending a lot. The [limits per user](#limits-per-user) slow it down. Set an alert well below the spending limit.
- **If you host a model yourself, a proxy in front of it has to answer HTTP 429 when its own rate limit is reached.** Some answer 503 by default, for example nginx (`limit_req_status` and `limit_conn_status` change it). dot-policy takes a 503 for an outage: it asks once more, and doesn't count the judgment against its author's share.

Get limits that are hard to use up for one user. These are estimates for the worst case with the default [limits per user](#limits-per-user), when all manifests are at the maximum of 128 KiB, about 40,000 tokens:

| Per minute and replica | Classifier | LLM |
|---|---|---|
| One user | 25 million tokens, 600 requests | 15 million tokens, 300 requests |
| The service accounts of one namespace | 100 million tokens, 2,500 requests | 25 million tokens, 500 requests |

- Ordinary manifests have a few hundred to a few thousand tokens, so lower limits work until somebody uses them up on purpose. At the least, take those for one user. They don't cover the service accounts that the same person can use, see below.
- In December 2026, OpenAI's limits for gpt-6-luna were 2, 10 or 180 million tokens per minute, depending on the account's usage tier. Jev's documentation gives no numbers, so ask for yours.
- They can't prevent every rate limit. OpenAI also answers 429 (`slow_down`) when traffic grows too fast, even within the limits: above 1 million tokens per minute, it asks for at most 50% more every 15 minutes. A burst of big, flagged manifests from one user can be enough.
- Providers may count the requests that they refuse. Judgments that end in a rate limit therefore count against their author's share, so that nobody can keep a limit reached by trying again and again. After the burst, one user is left with the default of 2 judgments per second. For the same reason, a request that was refused with 429 is never repeated.
- **One person can have several shares:** their own, and one for each namespace whose service accounts they can use, with 5 judgments per second. Your limits have to be above the sum, or that person can keep them reached: 2 + 5 + 5 per second are 720 requests per minute to the classifier, more than the 600 for one user.
- Several users together can still reach a limit, and audit counts too: use a separate account or project for everything else that calls the models.
- If you can't get such limits, lower `-admission-concurrency-per-…` and `-admission-burst-per-…`, and `-audit-rate`.

## How it can't lock the cluster

- Rules with `onJudgeFailure: Block` have a separate entry in the webhook configuration. For everything else, a dot-policy that is down admits. Rules in `Audit` mode never get into that entry, also if they say `Block`.
- That entry leaves out what a cluster needs to come back, for example after a restart of all nodes: Kubernetes' own components, `kube-system`, `kube-public`, `kube-node-lease`, dot-policy's namespace, nodes, RBAC, CRDs, webhook configurations, certificates, storage, priority classes, Karpenter and Cluster API. If such a thing can't be judged, for whatever reason, it is admitted with a warning, although the rule says `Block`. Violations in them are still rejected while dot-policy runs.
- `Block` can't be combined with the API group `*`, so nobody blocks a kind without naming its group.
- No rule covers dot-policy's namespace, its own CRDs or the rules themselves.
- Deleting dot-policy's namespace also deletes the webhook configuration, unless [Argo CD](installing.md#argo-cd-and-flux) manages it. The manager assumes that if the configuration has Argo CD's annotation or the label `app.kubernetes.io/instance`. If you set that label yourself, for example with Kustomize, delete the configuration together with the namespace. Uninstalling the chart deletes it too.

### What `Block` needs

While no replica of dot-policy answers, everything that rules with `Block` cover is rejected, except for the list above. The chart runs two replicas, on different nodes if possible, with a PodDisruptionBudget. Before you use `Block`, make that certain and keep other Pods from taking their place. (`config/` runs one replica and has none of this.)

```yaml
replicas: 2                                # or more
spreadOverNodes: DoNotSchedule             # needs as many nodes
priorityClassName: system-cluster-critical # or your own
```

All rules with `Block` together have to fit into one expression of the webhook configuration, which is enough for hundreds of ordinary rules. Those that don't fit are enforced, but block nothing while dot-policy is down. Their condition `Enforced` then has the reason `ActiveWithoutBlocking`.

Exclude the namespaces of your network, storage and DNS components from rules with `Block`, unless they are in `kube-system`. The same goes for their API groups, such as `cilium.io`.

### When something is blocked

If something is blocked that shouldn't be, set `onJudgeFailure: Admit` in the rule, or delete the configuration if dot-policy is down. The manager can't create it again, but Argo CD or Flux may, and the manager then fills it. They may also undo a change of the rule. **If one of them manages the rules or dot-policy, pause its automated sync first.** When you want it back, run `helm upgrade` with the values you use, or `kubectl apply -k config/default` if you installed it that way.

```sh
kubectl delete validatingwebhookconfiguration dot-policy-webhook
```

## Limits per user

Nobody can use up the judges for the others. The service accounts of a namespace share one limit, which is higher because Argo CD or Crossplane does everything from one namespace. What Kubernetes' controllers create counts for the namespace it is in. Answers from the [cache](judging.md#verdict-cache) and judgments that got no answer because of an outage are free. Those that end in a provider's [rate limit](#rate-limits-of-the-providers) are not. Limits apply to each replica.

| Flag | Default for `user` | Default for `service-accounts` | |
|---|---|---|---|
| `-admission-concurrency-per-…` | `4` | `8` | Manifests judged at the same time. Others wait for up to 10 seconds. Up to 2 more are judged for [warnings](#warnings-from-rules-in-audit-mode) |
| `-admission-burst-per-…` | `500` | `5000` | Judgments that somebody can cause at once |
| `-admission-rate-per-…` | `2` | `5` | Judgments per second after that |

The flags end with `user` or `service-accounts`. Nobody can use more than half of the memory for reading manifests either, or a quarter of the one for waiting requests. What becomes free goes to those who use the least, and among equals to those whose last turn is longest ago. Small manifests don't wait for big ones.

A manifest that waits longer than 10 seconds isn't judged. It is admitted with a warning and [audited later](#when-there-is-no-answer), or rejected with "try again" by a rule with `Block`. **So in a burst from one user, some manifests are admitted without a judgment although the judges work.** In a simulation with 40 manifests at once and 2 seconds per judgment, 17 weren't judged. A longer wait would hold up everybody's manifests for longer while the judges hang. Those that already have a place then still wait for the judge's own timeout, up to 18 seconds for the LLM, and so does the Kubernetes controller that sent them. Lower `-llm-timeout` if that is too long. If an operator stores results in annotations, as Crossplane does after it creates a cloud resource, a rejection can delay that. Try a rule with your operators before you enforce it on what they write.

### What it can cost

Rules in both modes cost something at admission. There is no limit for all users together, and [audit's daily limit](audit.md#cost) doesn't include admission. So a cluster that has only rules in `Audit` mode, which is the default, pays for changes too, for example if an operator keeps rewriting what they cover. These are estimates for somebody who uses up a share for a whole day, per replica, with one request to each judge at [the prices of our evaluation](audit.md#cost). The chart runs two replicas, so double them:

| Per day and replica | Judgments | Small manifests | All at 128 KiB |
|---|---|---|---|
| One user | 172,800 | $76 | $1,000 |
| The service accounts of one namespace | 432,000 | $190 | $2,500 |

The burst adds up to 500 or 5,000 judgments once. If requests have to be repeated, it can be three to four times as much. Judgments that end in an outage don't count: if only the LLM is down and says so at once, the classifier is paid for every flagged manifest, limited only by how many are judged at the same time. [One person can have several shares](#rate-limits-of-the-providers), one for each namespace whose service accounts they can use, so only a spending limit with the providers really limits the bill. When it is reached, [nothing can be judged](#when-there-is-no-answer), so set an alert well below it.

### Who can reach the webhook

It can't tell the API server from another client. Whoever can reach its port can send it manifests under any username, cause paid calls, use up other users' shares and find out what a rule lets through, without a trace in the API server's audit log. Limit access with a network policy if your cluster's network allows it: `networkPolicy.enabled` in the chart, with the addresses of the API server in `networkPolicy.webhookFrom`. They differ between clusters, so the default allows everybody.

### Who can change the webhook configuration

Whoever may update it, including whoever takes over the manager's service account, can send all writes in the cluster, also of Secrets, to a server of their choice. The manager may update and watch only its own configuration, by name. The chart also installs a ValidatingAdmissionPolicy that rejects every address but that of dot-policy's own Service in this configuration, whoever changes it (`webhook.restrictAddress`). Deleting the configuration and removing all webhooks from it are always allowed.

## Certificate

dot-policy makes its own certificate, valid for 90 days, keeps it in the Secret `dot-policy-webhook-certificate` and renews it after 60 days. All replicas notice a new one without a restart, and use it only once the API server trusts it. The manager can read and update only this Secret, and only in its own namespace. Audit keeps its key and its count of judgments there too, so the Secret is needed even if the certificate comes from elsewhere.

To use cert-manager instead, set `certManager.enabled` in the chart. It makes a CA of its own, or uses your issuer (`certManager.issuerRef`), which has to provide a `ca.crt`. Without the chart, mount cert-manager's Secret, set `-webhook-cert-path` to the directory, and add the annotation `cert-manager.io/inject-ca-from` to the webhook configuration. dot-policy then keeps the CA that cert-manager writes there. Without the annotation it uses `ca.crt` from the directory.

## Webhook settings

The chart and `config/default` set these. Without `-webhook-configuration` there is no webhook.

| Flag | |
|---|---|
| `-webhook-configuration` | The `ValidatingWebhookConfiguration` to keep up to date |
| `-webhook-service`, `-webhook-secret` | The Service and the Secret for the certificate, in the manager's namespace. Audit uses the Secret too |
| `-namespace` | The manager's namespace. Known inside a cluster, so it doesn't have to be set. The Service, the Secret and the lease for the leader election are there. Without it, audit forgets its key and its count when the manager stops |
