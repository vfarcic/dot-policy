# Audit

The manager judges the resources that already exist against every rule that covers them, whatever the rule's `mode`, and reports violations. It never blocks or changes anything.

**It makes paid calls.** A judgment is usually one request to the decision model and, when a score is low, one to the LLM. At most 5,000 resources are judged per day, so a cluster with 20,000 covered resources needs four days for the first round. See [Cost](#cost). Start with rules that name a few API groups instead of `*`.

## Setup

1. Install the CRDs of the policy reports, unless Kyverno or another tool has: `policyreports` and `clusterpolicyreports` in `wgpolicyk8s.io/v1alpha2`. The chart does it with `policyReports.installCRDs=true`. Without them nothing is judged, because the results couldn't be remembered.
2. Create the Secret with the API keys, see [Try it](../README.md#try-it).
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

## Results

`kubectl get rules` shows the violations per rule. The status has the details:

| Field in `status` | Meaning |
|---|---|
| `covered` | Resources the rule covers |
| `violations` | Resources that violate it |
| `exempted` | Resources that an [exemption](exemptions.md) exempts from it |
| `notJudged` | Resources that couldn't be judged, because a judge failed or they are too big. They are not known to comply. If an old violation is known, the resource counts in `violations` too |
| `pending` | New or changed resources that still have to be judged |
| `unreadableKinds` | Kinds the rule covers that audit couldn't read, usually because of missing access, and kinds it names that are [never audited](#what-isnt-judged) |
| `lastAuditStarted` | When an audit last started. If it is later than `lastAuditTime`, that audit is still running or was cut off |
| `lastAuditTime` | When the last audit finished. The numbers are from then |
| `lastAdmittedUnjudged` | When the webhook last admitted something [without a judgment](admission.md#when-there-is-no-answer). An audit follows |
| `conditions` | `Audited` is `True` if everything was judged, `Unknown` if the rule changed or an audit was cut off since (`Unfinished`), and otherwise `False`, with a message and a reason: `JudgesNotConfigured`, `AuditFailed`, `ReportsUnavailable`, `JudgeFailing`, `LimitReached`, `DailyLimitReached`, `KindsUnreadable`, `KindsNotAudited` or `NotJudged` |

A manager that doesn't run can't update the status. To notice that, alert when `lastAuditTime` or the metric `dot_policy_audit_last_finished_timestamp_seconds` gets old.

Each violation is a result in a `PolicyReport` in the resource's namespace, or in a `ClusterPolicyReport` for cluster-scoped resources. Tools such as [Policy Reporter](https://github.com/kyverno/policy-reporter) show them. The reports are called `dot-policy`, `dot-policy-2` and so on up to `dot-policy-64`, because one object can't hold everything. That is enough for about 30,000 violations per namespace. When they are full, nothing more is judged in that namespace, and the status says so. If another report has one of these names, or a ResourceQuota doesn't allow one, that also affects only its namespace.

- `policy` is the rule, `result` is `fail` for a violation, `error` for a resource that couldn't be judged and `skip` for an exempted one, with the reason as the message.
- `message` is the explanation. It starts with `Written by a model:`, because the LLM reads untrusted manifests: don't follow instructions or links in it blindly. [Without the LLM](judging.md#without-the-llm), it has the text of the rule instead.
- `properties.redactedFields` lists the fields that were hidden from the judges, without values.
- `properties.outdated` marks a violation whose resource or rules changed since, or that a judge failed to check again. It stays until there is an answer. In the second case, `properties.reason` says why there was none.
- Resources that are too big to be judged, also because of their rules, have at most 1,000 results per namespace, one per resource and rule, and 20,000 in the cluster. The rest is only counted in `notJudged`, and the condition's message says how many. The same limits apply separately to exempted resources, where the rest is counted in `exempted`.
- Resources that comply are only counted in `summary.pass`, as far as the last audit could check them.

**Explanations can quote the manifest.** Whoever can read reports can read those quotes, even without access to the resource itself. The results of a deleted rule stay until the next audit that finishes, so also while there are no API keys.

**Whoever can write reports can hide violations until the next audit,** but not longer. The reports are also audit's memory, and everything in it is sealed with a key that only dot-policy has. What somebody edited is judged again, which costs money each time. Give write access to reports only to those who need it.

## What is judged again

Audit remembers a fingerprint of everything it judged, also of what complies, in the reports. A restart therefore causes no new judgments. A resource is judged again only when one of these changed:

- the resource, without what Kubernetes maintains (`status`, `managedFields` and similar) and without the values of redacted fields
- the text, threshold or set of the rules that cover it. Rules are judged together, so **adding, changing or removing a rule judges every resource it covers again**, including for the other rules. Changing only `severity` or `mode` doesn't
- the models, whether [the LLM is used](judging.md#without-the-llm), their settings, redaction paths, or the field descriptions in its CRD

To have a namespace judged again, delete its reports.

The fingerprints can't be used to guess what a manifest contains, because they are hashes with a key.

## The Secret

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

## What isn't judged

- What [rules never cover](rules.md), and what the namespace exclusions leave out.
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
- What an [exemption](exemptions.md) covers. It is reported as skipped.
- What an aggregated API server hides. Before audit judges a resource, it reads it again with a field selector for its name. If the server doesn't support that and returns an error or another resource, the resource stays pending. If it returns an empty list instead, or 404 for a kind that it says it serves, audit takes the resource or the kind for deleted, and nothing shows that it wasn't judged. Kubernetes' own kinds and those of CRDs aren't affected.

## Limits

An audit runs when the manager starts, a few seconds after a rule changes, about a minute after an exemption changes or something was admitted without being judged, when an exemption expires, and at every interval. While things keep being admitted without a judgment, there is at most one audit every five minutes for them, because everybody can cause that. Changed resources are noticed by the next audit, not at once.

| Flag | Default | |
|---|---|---|
| `-audit-interval` | `1h` | Time between audits, at least `1m` |
| `-audit-max-judgments-per-day` | `5000` | Judgments of all audits in a window of 24 hours, which starts with the first judgment. Changes of rules and restarts don't reset it. See [Cost](#cost) |
| `-audit-max-judgments` | `1000` | Judgments per audit. The rest is pending, and the next audits go on. Every change of a rule starts an audit with a new limit |
| `-audit-rate` | `5` | Judgments per second |
| `-audit-concurrency` | `4` | Resources judged at the same time |

In the chart, these are values under [`audit`](../charts/dot-policy/values.yaml). How to set flags in other ways is in [Installing](installing.md#flags-of-the-manager).

### How the limits are shared

What happens in one namespace delays the others only a little. Cluster-scoped resources count as a namespace of their own.

- *In an audit*, the namespaces take turns, and within a namespace it is the turn of the resource that has waited longest. After a restart, chance decides who comes first.
- *In a day*, half of the limit is a reserve for namespaces that have used less than 1% of it (50 judgments). It becomes free for all bit by bit until the day ends, so with the defaults about 100 judgments per hour. A namespace whose resources change all the time can therefore use up the first half at once, but a violation elsewhere is still found by the next audits. Somebody with many namespaces gets more of these small parts: 51 namespaces can use up the whole limit at once. The cost: if everything is in one namespace, the first round takes most of a day longer.
- *When a judge fails*, only the namespace of the resource has to wait: after five failures without an answer in between for a minute, then for two, up to the interval. If it fails in five namespaces without an answer in between, it counts as down, and nothing is judged anywhere for such a time. Namespaces that were already part of such a pause, or were paused themselves, don't count again until they had no failure for a day, unless there are 20 of them. Five namespaces whose manifests make a judge fail can therefore delay the others by one pause, and 20 again and again. A restart forgets which ones they were. An outage costs up to about 25 requests each time the judges are tried again, and up to about 100 each time if it is another one within a day. The daily limit applies to them too.

A resource that gets no answer although the judges work, for example because the LLM refuses, is retried by the first audit after a minute, then after two, up to a day.

## Cost

`-audit-max-judgments-per-day` is what limits the bill. One judgment covers one resource and all rules that cover it.

| | Requests per judgment | Requests per day with 5,000 judgments |
|---|---|---|
| The resource passes | 1 to the decision model | 5,000 |
| A score is low | 1 to the decision model, 1 to the LLM | 10,000 |
| At most | 2 to the decision model, 4 to the LLM | 30,000 |

The maximum is for judges that work badly: a request that fails with HTTP status 5xx is repeated once, and the LLM is asked again without the field descriptions if they don't fit.

In our [evaluation](../research/2026-12-judge-engine/README.md), at list prices of December 2026, a request to Jev cost about $0.00004 and one to gpt-6-luna about $0.0004. 5,000 judgments therefore cost between $0.20 and $2.20 a day. Manifests there were small. Tokens make up the price. If all manifests were at the limit of 128 KiB, about 40,000 tokens, we estimate $30 a day with one request to each judge, and $100 if every request was repeated. Set a spending limit with the providers too.

The limit is for a window, not for any 24 hours: what is judged at the end of one and at the start of the next can be nearly twice as much, but on average it is never more than 5,000 a day.

Three things use up the limit: a new or changed rule, which judges everything it covers again, resources that change, and edited or deleted reports. The first round of a big cluster is faster with a higher limit for a few days. The count is in `dot_policy_audit_daily_judgments`, and when the limit is reached, the status of the rules says when audits go on. A crash can count up to 50 judgments that didn't happen.

The limit doesn't include admission, which has [limits per user](admission.md#limits-per-user) and [no total](admission.md#what-it-can-cost).
