# Admission

A rule with `mode: Enforce` rejects manifests that violate it. The manager generates the `ValidatingWebhookConfiguration` from the rules, so the API server calls dot-policy only for the API groups that such rules cover. Group wildcards are expanded from what is installed, and a new CRD is covered a moment after it is created.

Rules in `Audit` mode are never judged at admission, not even for a warning: that could take another request to the LLM, which users would wait and pay for. [Audit](audit.md) reports them.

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

The explanation comes from an LLM that read an untrusted manifest: don't follow instructions or links in it blindly. If fields were hidden from the judges, the message lists their paths, without values.

## What is judged

Creations and updates, also with `--dry-run=server`, which costs the same but changes nothing. Deletions are never judged. These are admitted without asking the judges:

- Updates that change only what Kubernetes maintains: `managedFields`, `generation` and similar, and `status` where it is a subresource. Everything else counts as a change, also a label.
- Updates that only remove finalizers from an object that is being deleted. Otherwise a violation could keep it from ever being deleted.
- Updates by Kubernetes' own components, and objects they create if the rule also covers the owner's kind. A Pod of a ReplicaSet is skipped by a rule that covers `replicasets`; a rule that covers only `pods` judges it. A ResourceClaim that Kubernetes creates for a Pod is skipped only by a rule that covers `resourceclaimtemplates`, because the Pod doesn't say what is in it. Kubernetes is recognized only by the username of the request, never by anything in the object. Argo CD, Flux, Crossplane and other operators count as users. So do cloud controller managers: exclude the namespaces or kinds they write if their updates, such as finalizers on Services, must never be rejected.
- What Kubernetes itself creates without an owner: Endpoints, EndpointSlices, the `default` ServiceAccount, the `kube-root-ca.crt` ConfigMap and a few more.
- What an [exemption](exemptions.md) covers.

`pods/binding` isn't judged either. Whoever may create bindings, usually only schedulers, can add labels and annotations to a Pod that way.

## When there is no answer

| What happens | `onJudgeFailure: Admit` (default) | `onJudgeFailure: Block` |
|---|---|---|
| A judge is down or slow, or refuses every request because of a wrong key or model name, its account has no credit, there are no API keys, or the rules that cover the manifest are together [too big](rules.md#fields) | Admitted with a warning, and audited about a minute later. If the judges still can't answer then, once they can | Rejected with "try again" |
| dot-policy itself is down | Admitted. The next audit finds it | Rejected by the API server |
| The LLM refuses to review the manifest, or its answer is cut off or unusable | Rejected | Rejected |
| The manifest is too big or nested too deeply to judge, or dot-policy fails while it works on it | Rejected | Rejected |
| The client's timeout is too short for the judges | Rejected with "try again" | Rejected with "try again" |
| Somebody's [share](#limits-per-user) of the judges is used up, or all users together have too much to judge | Rejected with "try again" | Rejected with "try again" |
| The [rate limit](#rate-limits-of-the-providers) at a judge's provider is reached (HTTP 429) | Rejected with "try again" | Rejected with "try again" |

Outages admit, authors don't: the author of a request can cause the last five, so admitting them would be a way around the rules. The LLM is asked only when the classifier has already flagged the manifest.

- **An HTTP status such as 400, 401 or 404 from a judge counts as an outage,** because a wrong key or model name looks like that, and everything would be rejected otherwise. Refusals by a content filter don't count, nor does a manifest that is too big for the model: those are rejected.
- **That time ran out doesn't count as an outage by itself.** When time runs out, a manifest is admitted without a judgment only if a judge failed when it was asked about this manifest, with all the time it is ever given, or if the manifest had to wait because the classifier didn't answer others. An LLM that takes long for some manifests is no reason to admit others: while it is down, a manifest that has to wait for flagged ones of the same author is rejected with "try again".
- **An LLM that takes too long counts as an outage,** also for a manifest that the classifier flagged. The warning then says that it may violate the rule, and the reason in the metric is `JudgeFailedFlagged`. A manifest made to keep the LLM thinking could use this, until the audit a minute later finds it. Use `Block` where that matters.
- **"Try again" comes with a `Retry-After` header.** `kubectl` and most controllers then retry by themselves, up to ten times, before they show the message. During an outage, a manifest under a rule with `Block` can therefore take minutes to be rejected.

dot-policy answers within 27 of the 30 seconds that Kubernetes allows a webhook, or earlier if the client has a shorter timeout. Judges need up to 25 seconds when they are slow, so don't set a shorter `--request-timeout`. Keep `-jev-timeout` and `-llm-timeout` together at 25 seconds or less for the same reason: a judge that hangs for longer is no outage for the webhook, so flagged manifests are rejected with "try again". A judgment goes on when a client gives up, and the next try finds its answer.

## Rate limits of the providers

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

## How it can't lock the cluster

- Rules with `onJudgeFailure: Block` have a separate entry in the webhook configuration. For everything else, a dot-policy that is down admits.
- That entry leaves out what a cluster needs to come back, for example after a restart of all nodes: Kubernetes' own components, `kube-system`, `kube-public`, `kube-node-lease`, dot-policy's namespace, nodes, RBAC, CRDs, webhook configurations, certificates, storage, priority classes, Karpenter and Cluster API. When a judge is down, these are admitted too. Violations in them are still rejected while dot-policy runs.
- **A [rate limit](#rate-limits-of-the-providers) is different:** while it is reached, these exceptions don't hold. What an enforced rule covers and has to be judged is rejected with "try again", whatever the rule's `onJudgeFailure`. That includes nodes, and Pods that Kubernetes creates for an owner that the rule doesn't cover. It normally ends within minutes. If it doesn't, set `mode: Audit` in the rules that cover them, or [delete the webhook configuration](#when-something-is-blocked).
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
| `-admission-concurrency-per-…` | `4` | `8` | Manifests judged at the same time. Others wait for up to 20 seconds |
| `-admission-burst-per-…` | `500` | `5000` | Judgments that somebody can cause at once |
| `-admission-rate-per-…` | `2` | `5` | Judgments per second after that |

The flags end with `user` or `service-accounts`. Nobody can use more than half of the memory for reading manifests either, or a quarter of the one for waiting requests. What becomes free goes to those who use the least, and among equals to those whose last turn is longest ago. Small manifests don't wait for big ones.

A manifest that waits too long is rejected, not admitted. Otherwise flooding dot-policy would be a way around the rules. If the wait is long because the classifier doesn't answer, that is an outage: at least half of the time of somebody's own slots, or of all slots, must have been lost to that.

If an operator stores results in annotations, as Crossplane does after it creates a cloud resource, "try again" can delay that. Try a rule with your operators before you enforce it on what they write.

### What it can cost

There is no limit for all users together. These are estimates for somebody who uses up a share for a whole day, per replica, with one request to each judge at [the prices of our evaluation](audit.md#cost). The chart runs two replicas, so double them:

| Per day and replica | Judgments | Small manifests | All at 128 KiB |
|---|---|---|---|
| One user | 172,800 | $76 | $1,000 |
| The service accounts of one namespace | 432,000 | $190 | $2,500 |

The burst adds up to 500 or 5,000 judgments once. If requests have to be repeated, it can be about three times as much. [One person can have several shares](#rate-limits-of-the-providers), one for each namespace whose service accounts they can use, so only a spending limit with the providers really limits the bill. When it is reached, that is an [outage](#when-there-is-no-answer), so set an alert well below it.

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
