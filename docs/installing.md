# Installing, upgrading and removing

[Try it](../README.md#try-it) in the README has the commands to install dot-policy with Helm. Good to know:

- **Keys** come only from the Secret `dot-policy-judges` (`judges.existingSecret`), never from chart values, which Helm would store. Without it dot-policy runs but judges nothing. Restart it after you create or change the Secret: `kubectl -n dot-policy-system rollout restart deployment dot-policy-controller-manager`.
- **`policyReports.installCRDs=true`** installs the CRDs that [audit](audit.md) needs for its results. Leave it out if Kyverno or another tool has installed them or will. Helm leaves CRDs that belong to somebody else alone and never deletes them.
- **Each version of the chart runs the image published with it,** by digest. `image.tag` or `image.digest` override that. If you copy the image to your own registry, use a tool that keeps the digest, such as `crane copy`, or set `image.tag`.
- **One cluster can have one dot-policy.** The names of its objects don't depend on the name of the release.
- **On managed clusters, a firewall may block port 9443** of the Pods from the control plane. Then nothing is enforced, see [Checking that it works](admission.md#checking-that-it-works).

To check that the chart was published by this repository's workflow from `main`:

```sh
gh attestation verify oci://ghcr.io/vfarcic/charts/dot-policy:<version> --repo vfarcic/dot-policy \
  --signer-workflow vfarcic/dot-policy/.github/workflows/publish.yml --source-ref refs/heads/main
```

For the image, use `oci://ghcr.io/vfarcic/dot-policy:<version>`. Without the last two options, any workflow on any branch would do.

## Chart values

All values, with comments, are in [`values.yaml`](../charts/dot-policy/values.yaml), or `helm show values oci://ghcr.io/vfarcic/charts/dot-policy`. A misspelled value fails the installation. The most important ones:

| Value | Default | |
|---|---|---|
| `replicas` | `2` | With one, manifests are admitted unjudged while its node is drained, or rejected by rules with `Block`. Each replica has its own cache and [limits per user](admission.md#limits-per-user) |
| `priorityClassName`, `spreadOverNodes`, `podDisruptionBudget.enabled` | none, `ScheduleAnyway`, `true` | See [What `Block` needs](admission.md#what-block-needs) |
| `judges.withoutLLM` (`-without-llm`) | `false` | Let the classifier [decide alone](judging.md#without-the-llm) |
| `judges` | Jev and OpenAI | URLs, [models](judging.md#other-models), timeouts and the threshold |
| `audit` | [Limits](audit.md#limits) | Interval and limits of audits |
| `audit.customResources` | none | API groups of custom resources that audit may read |
| `admission` | [Limits per user](admission.md#limits-per-user) | Limits for judgments at admission |
| `excludedNamespaces` (`-excluded-namespaces`) | system namespaces | Namespaces that no rule covers, with `*` for any characters. Replaces the default list. dot-policy's own namespace is always added |
| `redactPaths` (`-redact-paths`) | none | Fields that are [never sent](judging.md#what-is-sent-to-the-judges), such as `spec.userData` or `metadata.annotations["example.com/note"]` |
| `certManager.enabled` | `false` | Use cert-manager for the webhook's [certificate](admission.md#certificate) |
| `networkPolicy.enabled` | `false` | Limit who [reaches the webhook](admission.md#who-can-reach-the-webhook) and the metrics |
| `serviceMonitor.enabled` | `false` | For the Prometheus operator. Bind its service account to the ClusterRole `dot-policy-metrics-reader` |
| `webhook.restrictAddress` | `true` | A ValidatingAdmissionPolicy that lets the webhook configuration point only at dot-policy's own Service |
| `extraArgs`, `extraEnv` | none | Other flags, and variables such as `HTTPS_PROXY` |

### Flags of the manager

The chart passes its values as flags. In the other pages, settings are named by their flags. For those without a value, use `extraArgs`. Lists are separated by commas there. The flags for the models (`-jev-url`, `-llm-model`, `-threshold` and so on) are those of [`rule-test`](testing-rules.md#settings). Each flag can also be set with an environment variable, `DOT_POLICY_` and its name in capitals: `DOT_POLICY_AUDIT_INTERVAL` for `-audit-interval`. Flags win. API keys come only from `TYPESAFE_API_KEY` and `OPENAI_API_KEY`.

Kubernetes sets variables for Services that can have the same names, such as `DOT_POLICY_WEBHOOK_PORT=tcp://10.96.0.7:443`. A value like that is ignored if it is a whole address.

## What dot-policy may do in the cluster

This is what the chart allows its service account. The permissions are in [`config/rbac/`](../config/rbac).

- **Read** (`list`) the built-in kinds in all namespaces, including ConfigMaps and RBAC, but **no Secrets**. Custom resources only if you [give it access](audit.md#setup). CRDs, rules and exemptions it also watches.
- **Read and update one Secret,** `dot-policy-webhook-certificate`, by name and only in its own namespace. The Secret with the API keys is passed to its Pods by Kubernetes.
- **Update one webhook configuration,** `dot-policy-webhook`, by name. It can't create or delete any. Why that is still powerful is in [Admission](admission.md#who-can-change-the-webhook-configuration).
- **Write** policy reports in all namespaces, and the status of rules.
- In its own namespace, manage leases, for the leader election, and write Events.
- Ask the API server who is calling and what they may do (`TokenReview` and `SubjectAccessReview`), to protect its metrics.

It can't change or delete your workloads. What it sends to the providers is in [What is sent to the judges](judging.md#what-is-sent-to-the-judges).

## Upgrading

`helm upgrade` also updates the CRDs. It keeps your rules, the certificate, and audit's key and count. Don't use `--force-replace` (`--force` in Helm 3): it empties the [Secret](audit.md#the-secret), so everything is judged again.

## Removing it

`helm uninstall dot-policy --namespace dot-policy-system` removes the webhook configuration first, so nothing is blocked, also if dot-policy doesn't run. The Secret with audit's key goes too. These stay:

- the CRDs with your rules and exemptions. `kubectl delete crd rules.policy.devopstoolkit.ai exemptions.policy.devopstoolkit.ai` deletes them all
- the policy reports and their CRDs. `kubectl delete policyreports --all-namespaces --field-selector metadata.name=dot-policy` deletes the first report of every namespace; big ones have [more](audit.md#results). If you only delete a rule and keep dot-policy, its results go with the next audit that finishes
- the Secret with your API keys, and the namespace

## Installing over an existing installation

Helm refuses to use objects that exist and belong to something else:

- If you install it again into another namespace or with another release name, add `--take-ownership`.
- If you installed it with `kubectl apply -k config/default`, run `helm install` for the same namespace with `--take-ownership --force-conflicts` (Helm 4). Rules, certificate, and audit's key and count are kept. **Add `--force-conflicts` to every later `helm upgrade` too:** `kubectl` stays an owner of all fields that were the same in both, so an upgrade that changes one of them, for example a flag or a CRD, fails without it. Nothing is lost if you forget it.

## Argo CD and Flux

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
- With `selfHeal`, Argo CD should create the webhook configuration again after you delete it to [switch off enforcement](admission.md#when-something-is-blocked). Pause the automated sync first.
- Deleting the Application deletes the webhook configuration only if Argo CD tracks objects in the usual way, with its annotation or the label `app.kubernetes.io/instance`. The manager recognizes both. With another label, delete the configuration yourself: `kubectl delete validatingwebhookconfiguration dot-policy-webhook`. CRDs are kept.

**Flux** installs charts with Helm's own code and access to the cluster, so everything works as with `helm`.

These settings follow from the documentation and code of both tools. They haven't been tested with them yet.
