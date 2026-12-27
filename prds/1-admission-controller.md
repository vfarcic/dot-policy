# PRD #1: Admission controller for plain-English policies

**Issue**: [#1](https://github.com/vfarcic/dot-policy/issues/1)
**Status**: In progress
**Priority**: High
**Created**: 2026-12-26

## Problem

Policy engines such as Kyverno match specific fields of specific kinds. A rule like "AWS resources must be created in US regions only" applies to every CRD that can create an AWS resource: Crossplane providers, ACK controllers, platform abstractions with their own fields (`geo: frankfurt`), and core kinds that merely mention a region. Writing a policy for every permutation is tedious and error-prone, and a CRD installed after the policies were written passes every rule.

## Solution

Rules are custom resources written in plain English. A validating admission webhook sends each incoming manifest, together with the rules that apply to it, to a fast classifier (Jev, by TypeSafe AI). Manifests Jev admits go through. Manifests it rejects go to an LLM, which either confirms the rejection with an explanation the user sees, or overturns it as a false positive. Before anything is enforced, the same engine audits existing resources and records violations with explanations.

Kyverno and Alertmanager stay. They handle rules that can be spelled out exactly. This project handles rules that span more shapes than anyone wants to enumerate.

### Design decisions

| Decision | Reason |
|---|---|
| Each rule must name the API groups it covers (`"*"` is allowed, but never a default) | Without scoping, ordinary writes (a Deployment with `AWS_REGION: eu-west-1`) were rejected and fell to the slow path |
| All rules for a manifest in one Jev request | Fewer wrong rejections than one rule per request (5/47 vs 8/47 clean manifests blocked) |
| The LLM gets the CRD field descriptions | Upjet CRDs carry the cloud defaults (DynamoDB encryption, sizes) that models otherwise guess wrong |
| No agent loop at admission | Webhooks time out after at most 30 s; an agent with cluster access adds latency and can leak what it reads into the denial message |
| Only changes made by users are judged, whether made directly or through a tool such as Argo CD. Writes by Kubernetes' own components are skipped, except objects they create without an owner that the rule covers. Parts of a manifest that Kubernetes maintains are left out. See [What counts as a change](#what-counts-as-a-change) for the exact conditions; the exception awaits the user's confirmation | Kubernetes rewrites objects constantly. Judging those writes costs time and money, and a rejection would block Kubernetes instead of a person who can fix the manifest. Without the exception, a rule that names only `pods` could be avoided by creating a Deployment |
| Verdict cache per manifest hash | Answers vary slightly between runs; without a cache, reapplying until it passes is a way through |
| Every LLM overturn is logged, without its explanation | Overturns are the only way a Jev rejection becomes an admission, so they're the record of misses. The explanation can quote the manifest, so only the engine's caller gets it |
| Exemptions, like Kyverno's PolicyException: a namespaced `Exemption` kind that lists rule names and specific resources, with a required reason and an optional expiry | A wrong block costs minutes instead of a stuck deployment. The reason and expiry keep exemptions reviewable |
| An exemption covers only its own namespace | Namespace RBAC decides who can exempt what. The cost: cluster-scoped resources can't be exempted at first |
| Audit before enforcement | Rule wording gets fixed on real resources before anything is blocked |
| `spec.mode` per rule: `Audit` (default) reports violations without blocking, `Enforce` also rejects at admission | Rules are enabled for blocking one at a time, and a new rule never blocks by accident |
| `spec.severity` per rule: `low`, `medium` (default) or `high`, set by the rule author, used only for reporting | It says how much a violation matters; the decision model's score says how likely the manifest is to comply. Severity never affects admission |
| Audit results are standard `PolicyReport` resources, plus violation counts in each Rule's status | Existing dashboards can read them, and the counts show at a glance which rules are violated |
| Rules are tested with a CLI that runs a rule file against a folder of example manifests marked admit or reject | It needs no cluster and works in CI |
| Go with Kubebuilder | Same stack as dot-ai-controller; the Python experiment stays as the evaluation baseline |
| API group `policy.devopstoolkit.ai`; rules are cluster-scoped, exemptions namespaced | Rules are platform guardrails; RBAC limits who can create exemptions |
| Decision model and LLM are both pluggable | Users pick any model, including self-hosted ones. Jev and gpt-6-luna are what we test with |
| Judges that are down admit | Jev alone blocked 5/47 clean manifests, so a rejection counts only once the LLM confirms it |
| A Helm chart is the main way to install dot-policy: CRDs, manager, permissions, webhook service and certificates | One chart sets everything up. The manager still generates the webhook configuration from the rules, and API keys come from an existing `Secret`, never from chart values |
| dot-policy creates and renews its own webhook certificates; cert-manager is optional | The chart works without anything else installed |
| CI on `main` publishes the image and the chart to `ghcr.io` when a merge changes either. They share one version. Provisional: every change to either releases at least a patch version, see [Helm chart and releases](#helm-chart-and-releases) | Merges that only change docs publish nothing |
| CI on PRs validates both and publishes nothing: it lints and renders the chart and installs it in a temporary KinD cluster on the CI runner | A broken chart is caught before it is merged |
| Each published chart defaults to the image version published with it, never `latest`; users can override it | Installing a given chart version always runs the same dot-policy version |

### Rule scope

```yaml
apiVersion: policy.devopstoolkit.ai/v1alpha1
kind: Rule
metadata:
  name: aws-us-only
spec:
  rule: AWS resources must be created in US regions only.
  match:
    apiGroups: ["*.aws.m.upbound.io", "*.services.k8s.aws"]  # required; "*" allowed
    resources: ["*"]          # default
    scope: "*"                # default; or Namespaced / Cluster
    namespaces:               # default: all except system namespaces
      exclude: ["sandbox-*"]
```

- The namespace filter affects namespaced resources only.
- System namespaces are excluded by default: `kube-system`, `kube-public`, `kube-node-lease` and dot-policy's own. Users can change the list.
- A wildcard in `namespaces.exclude` lets anyone who can create a namespace with a matching name avoid the rule.
- Never judged, even with `"*"` (no override):
  - `Secret` objects, Events and Leases
  - everything in `authentication.k8s.io` and `authorization.k8s.io` (a `TokenReview` holds a live bearer token)
  - everything in `policy.devopstoolkit.ai`, so that a badly worded rule can't reject the edit that fixes it
  - policy reports (`wgpolicyk8s.io` and `openreports.io`), which are audit's own output
  - subresources, such as `status`, `scale` and `exec`. The exceptions are `pods/ephemeralcontainers` (used by `kubectl debug`) and `pods/resize`: their requests carry the whole Pod, so they are judged as `pods`. For some built-in kinds, requests to `status` or `finalize` can also change labels or annotations, which no rule sees. What to do about it is [open](#what-counts-as-a-change)
- Rules about replica counts don't see `kubectl scale`: it sends a `Scale` object, not the manifest.
- A Rule that names nothing but never-judged kinds or groups is rejected. Mixed and wildcard rules are accepted.
- Upper limits: 4000 characters for `rule`, 100 entries for each list in `match`. All rules for a manifest share one request to the decision model, so one oversized rule could make every request too big.
- The webhook configuration is generated from the rules, so the API server doesn't call dot-policy for groups no rule covers. Kubernetes accepts only exact groups or `*`, so group wildcards are expanded from the installed CRDs and updated when CRDs are added.

#### What counts as a change

Work for the webhook and audit slices.

**What is compared:**

- Exactly these parts, which Kubernetes maintains, are left out:
  - In `metadata`: `managedFields`, `resourceVersion`, `generation`, `uid`, `creationTimestamp`, `deletionTimestamp`, `deletionGracePeriodSeconds` and `selfLink`.
  - `status`, but only for resources that have the `status` subresource. Elsewhere it is ordinary data that users can write, so it is judged like the rest.
- Everything else counts as a change, including labels, annotations, finalizers and owner references.
- On update, the webhook compares the old and the new object without the parts left out. If nothing else changed, it admits without judging.

**Who made the change:**

- Writes by Kubernetes' own components are skipped, except for some of the objects they create (next point). GitOps tools, Crossplane and other operators are not Kubernetes' own components: their writes are judged.
- **Proposal, awaiting the user's confirmation:** when a Kubernetes controller creates an object, it is skipped only if its owner can be identified and the rule also covers the owner's kind (a Pod created for a ReplicaSet, by a rule that covers `replicasets`). Otherwise it is judged. This applies to each rule separately.
  - Without this, a rule that names only `pods` could be avoided by creating a Deployment.
  - Some objects have no owner reference, such as the PersistentVolumeClaims from a StatefulSet's `volumeClaimTemplates` with the default retention policy. They are judged.
  - A short explicit list of objects is skipped regardless, such as Endpoints and EndpointSlices. The webhook slice settles the list. The `kube-root-ca.crt` ConfigMap and the `default` ServiceAccount, which Kubernetes creates in every namespace without an owner, are candidates.
  - Remaining limit: a covered owner may never have been judged, because it predates the rule or was admitted during an outage. What is created for it is then skipped at admission, and only audit reports the violation.
- Kubernetes' own components are recognized only by the authenticated username in the admission request, matched against an exact list. The list includes the controllers' own service accounts and `system:kube-controller-manager`, which all controllers share on some clusters. These are never used:
  - anything in the object, such as owner references or manager names in `managedFields`, because users can set it
  - the `kube-system` service account group, because operators can run there too

**Audit** has no request to look at, so it sees neither the old object nor who wrote it. It leaves out the same parts, so a change in them alone doesn't cause a new judgment. It recognizes objects written by Kubernetes' own components by their controller owner reference, see [Audit](#audit).

**Open:**

- **For the webhook slice:** requests to `status` and `finalize` can change metadata that no rule sees. Checked with envtest on Kubernetes 1.37.0: requests to `status` of namespaces, pods, services and ingresses, and to `namespaces/finalize`, can change labels and annotations; `deployments/status` can change only annotations. Whoever may write these subresources can therefore avoid rules about labels and annotations. Either accept it, with audit as the backstop, or judge such requests when something other than `status` changed. The second option makes the API server call the webhook for every status update of the covered kinds.
- **Awaiting the user:** whether to skip updates that only remove finalizers from an object that is already being deleted. If they are judged, an enforced rule that the object violates can leave it stuck in deletion.

For the webhook slice:

- The generated webhook configuration must list `pods/ephemeralcontainers` and `pods/resize` explicitly wherever a rule covers `pods`. Neither `pods` nor `*` matches them there. Checked with envtest on Kubernetes 1.34.1 and 1.37.0: both arrive as an `UPDATE` with the whole Pod.
- `match.Resource.Namespaced` must come from the resource's scope, not from whether the request has a namespace: requests for `Namespace` objects carry the object's own name as the namespace.
- The metrics network policy (`config/network-policy/`, not enabled by default) selects the manager's Pods, so it needs an ingress rule for the webhook port. Without one, enabling it blocks the webhook, and with `failurePolicy: Ignore` every manifest is admitted.

### Judges

- **Decision model:** returns a score between 0 and 1 per rule. First adapter: Jev.
- **LLM:** confirms or overturns a rejection and explains it. First adapter: OpenAI-compatible, with configurable URL and model.
- **Threshold:** scores at or above it are admitted, lower ones go to the LLM. The default is 0.7. Scores of different models aren't comparable, so it is set with the decision model, with an optional override per rule (`spec.thresholdPercent`, 1 to 100). Expect to adjust it as we learn.

### When a judge can't answer

- **Decision model or LLM down:** admit, log it, count it in a metric, return an admission warning, and have audit recheck the resource. Never cache it as a pass. A rule can opt into blocking instead (`spec.onJudgeFailure: Block`; the default is `Admit`).
- **dot-policy itself down:** admit by default (webhook `failurePolicy: Ignore`). Kubernetes sets this per webhook, so rules that opt into blocking need a separate webhook entry.
- **The manifest is the cause** (too big to judge, or too much work to redact): deny with a clear message. Admitting it would be a way around the rules.
- **Too many manifests at once:** the engine limits simultaneous judgments. One that runs out of time while waiting is a judge failure like any other.

For the webhook slice:

- Set the webhook's `timeoutSeconds` explicitly. Kubernetes defaults to 10 s, and the slowest LLM call in the evaluation took 12.3 s. It must be longer than the engine's own timeout (25 s by default) and at most 30 s.
- Label explanations as written by a model. The LLM reads untrusted text, so an explanation can contain misleading advice or links.
- **Open, for the user:** deny in `Enforce` mode, whatever `onJudgeFailure` says, when the LLM refused (`Refused`) or its answer was cut off (`CutOff`)? The author can provoke either, after the decision model has already flagged the manifest. The engine reports both reasons and doesn't decide.
- **Open, for the user:** whether to show users which fields were redacted. The engine returns their paths, without values.

### Audit

`internal/audit` runs in the manager. The README explains it to users. **These are provisional choices by the orchestrator or made while building it, to be confirmed by the user:**

- **Reports use `wgpolicyk8s.io/v1alpha2`.** Checked in December 2026: Kyverno writes it by default, and `openreports.io` only with `openreports.enabled`, an alpha feature since 1.15. Policy Reporter reads both, whichever the cluster serves. The working group's repository says that the API moved to OpenReports, so a switch will come: the group, version and kinds are constants in `internal/audit/report.go`, but its RBAC marker and CRDs have to change too, and the switch judges everything again.
- **The reports are also the memory.** Audit may write nothing but reports and Rule status, so this is where verdicts survive a restart. Violations carry a fingerprint; what complies is a list of fingerprints in an annotation, 24 bytes per resource, and is counted in `summary.pass` without a result of its own.
  - Without the reports' CRDs, or when a namespace's reports can't be written, nothing is judged there: it would be paid for again and again.
  - The fingerprint covers the redacted manifest, not the original. A changed secret causes no new judgment, since the judges never see it, and its hash doesn't end up in a report. `DOT_POLICY_FINGERPRINT_KEY` optionally turns fingerprints into keyed hashes.
  - Whoever can write reports can forge them. Without a key that includes the memory of what complies.
- **One audit covers all rules,** because they are judged together. A change of the rules interrupts a running audit and starts another one.
- **The limit is per audit,** so frequent changes of rules can exceed what one interval would allow.
- **An old violation stays, marked as outdated,** while its resource waits for a new judgment. Otherwise a violation could disappear because a limit was reached.
- **Objects created by Kubernetes' controllers** are recognized by a controller owner reference to an object that exists, for a fixed list of pairs such as Pod and ReplicaSet. Users can write such references. The remaining gap: a Pod that points at an existing ReplicaSet avoids a rule that covers both kinds.
- **Never audited,** because Kubernetes writes them and they change constantly: Endpoints, EndpointSlices, ComponentStatuses, LeaseCandidates, PodCertificateRequests, IPAddresses, StorageVersions and `*.metrics.k8s.io`. The `kube-root-ca.crt` ConfigMap and the `default` ServiceAccount are judged. The webhook slice should settle one list for both.
- **No watches on resources.** Lists, page by page, at every interval keep memory bounded and one user's rapid changes from causing a stream of calls. The cost: a violation is noticed up to one interval later.

For the Helm chart: the CRDs of the reports have to come from somewhere, uninstalling leaves the reports behind, and the aggregated ClusterRole for custom resources (`config/rbac/audit_custom_resources_role.yaml`) belongs in it.

### Rule testing

`cmd/rule-test` runs the engine on example manifests. It is a separate binary, so the image and the chart hold only the manager. See the README for how to use it. Choices made while building it:

- The expected answer is the folder, `admit/` or `reject/`. With several rules, `reject/<rule name>/` says which rule has to reject the example. Other rules may reject it too.
- A manifest is judged against all given rules that cover it, in one request, as at admission.
- Mistakes in files stop the run before any paid call. They include unknown fields in a Rule, as with `kubectl`, examples that no rule covers, and anything in a file that would otherwise be skipped silently, such as a second JSON object.
- A rule without a `reject` example of its own is only a warning, also when it covers another rule's examples. So are a rule that covers no `admit` example, empty folders, ignored files that look like manifests, and subfolders of the folder with CRDs. `-fail-on-warnings` treats them like mistakes in files; it is off by default.
- Files are treated as hostile, because CI runs on pull requests: only regular files of limited size, no links that leave the examples folder, and no text from them that a terminal or CI system could take for a command.
- CRD files need a group, a plural name and a valid scope. They can't define a kind twice or redefine a built-in one, which could turn off the namespace exclusions.
- An example that is unstable across repeats fails the test. An incomplete test (exit code 2) takes precedence over a failed one (1).
- Built-in kinds come from a table generated from the API server that envtest runs, so a test fails when a new Kubernetes minor changes it.
- **Known differences from admission** (the README explains them to users):
  - Only the given rules are judged together. At admission it is every rule in the cluster that covers the manifest, which changes answers (see [Evidence](#evidence)), so rules that will be enabled together should be tested together.
  - The webhook gets objects after the API server has filled in defaults and pruned unknown fields of custom resources; the CLI judges the example as written.
  - An example without a namespace is matched as `default`, but the judges don't see one.
  - The cluster's namespace exclusions, including dot-policy's own namespace, and its extra redaction paths aren't known.
  - Mutating webhooks, exemptions, and skipped updates and writes aren't simulated.

### Helm chart and releases

For the Helm chart milestone. **These are provisional choices by the orchestrator, to be confirmed by the user:**

- Any change to the image or the chart releases at least a patch version, whatever the commit type. Otherwise Renovate's `chore(deps)` commits, which include security updates, would never be published. Published tags are never overwritten.
- The chart refers to the image by version and digest.
- The chart creates the `Secret` for the certificate, empty, and the webhook configuration, without webhooks in it. The manager fills in both.
  - Kubernetes can't limit `create` by name. This way the manager needs no `create`: it only updates the two by name, the `Secret` in dot-policy's own namespace.
  - Helm removes both on uninstall, so no webhook configuration stays behind that blocks requests.
  - Upgrading the chart must not empty what the manager wrote. The install test in CI has to include an upgrade that checks it.
- Uninstalling the chart must not delete the user's Rules, and upgrading the chart must upgrade the CRDs. Helm does only one of them by itself: it never upgrades CRDs in `crds/`, and uninstalling deletes CRDs in templates, with every Rule.
- With cert-manager enabled, the manager and cert-manager must not overwrite each other's CA in the webhook configuration.
- The install test in CI uses fake judges, because pull requests from forks have no keys. `CLAUDE.md` says that tests never use a real cluster, so it needs an exception for KinD on CI runners.
- Only the publishing job on `main` may write packages.

### Limits that are accepted

- **CRD authors are trusted.** The LLM relies on the defaults in field descriptions, so a false one ("always private") can get a violation overturned.
- **A borderline violation can be retried.** The verdict cache stops identical retries only: changing an annotation gets a new judgment, and answers vary slightly. Audit is the backstop.

### What leaves the cluster

- Only resources that a rule covers are sent, without the last-applied annotation and the [parts Kubernetes maintains](#what-counts-as-a-change).
- Values are redacted on a best-effort basis: known formats (private keys, AWS keys, JWTs, tokens with a known prefix), field names such as `password` or `token`, CRD fields with `format: password`, and paths users add. A `<redacted>` marker shows the judge that a value was there.
- Secrets are replaced where they are. YAML and JSON in strings are parsed to find them, but never written back, so only the markers add to their size.
- Only what looks like a secret is hidden, not what surrounds it. Otherwise a fake private-key header in a comment would hide content from the judges. Keys are therefore recognized by their content, line by line.
- All work on a manifest counts against one budget. When it is used up, the manifest is the cause: it is refused like one that is too big, and nothing is sent.
- API keys go over https only. Plain http with a key has to be allowed explicitly, for models inside the cluster. Without a key, http is accepted, and manifests are sent unencrypted. The manager warns about judges reached over http at startup.
- Redaction can't find every secret. Document that, and point users who can't accept it to self-hosted models.

## Evidence

A simulation on 2026-12-26: 6 plain-English rules, 115 manifests valid against real CRD schemas (Crossplane AWS/GCP/Azure, ACK, CloudNativePG, two custom platform CRDs, core and Flux kinds), 690 rule-manifest pairs, of which 59 violations. No cluster; manifests were judged directly. Rules, manifests, scripts and raw results: [research/2026-12-admission/](../research/2026-12-admission/).

| Judge | Violating manifests admitted | Clean manifests blocked |
|---|---|---|
| Jev alone, one rule per request | 1/56 | 8/47 |
| Jev alone, all rules in one request | 1/56 | 5/47 |
| gpt-6-luna alone | 1/56 | 5/47 |
| Kyverno policies written by gpt-6.2-sol per kind, every kind known | 4/56 | 10/47 |
| Same, ACK and custom CRDs installed after the policies | 17/56 | 8/47 |
| Jev, then an LLM on Jev's rejections (simulated) | 1/56 | 1/47 |

- Jev found regions in fields it had never seen: ACK annotations, zone IDs, replicas, arrays, city names. It wasn't fooled by lookalike strings or by prompt injection (9/9).
- Scores separated cleanly: valid pairs median 0.98, violations median 0.02.
- Jev p50 latency 0.23 s, against 1.2 s for gpt-6-luna.
- About 2% of pairs changed answer across three repeats.
- Every wrong block that survived the LLM pass looks fixable by rule wording or CRD descriptions (by analysis, not yet rerun): DynamoDB encryption (`enabled: false` means an AWS-owned key), DynamoDB treated as public, a CloudNativePG backup to an EU bucket, an `owner` field where the rule said "tag".
- The one miss: SSH open to `0.0.0.0/1`. The rule said "the whole internet", and the models read it literally.

## Implementation notes from the experiment

**Jev call that worked.** `POST https://api.typesafe.ai/v1/systemone`, `Authorization: Bearer $TYPESAFE_API_KEY`, model `jev-1.16.0`. The `state` is plain text with the rules and the manifest YAML; each rule is a `noul` question, and the answer (`answers.<rule>.noul`) is a probability between 0 and 1 that the manifest should be admitted. Several questions fit in one request. Working code: `research/2026-12-admission/judge_multi.py`.

```json
{
  "model": "jev-1.16.0",
  "state": "Admission rules:\nR1: AWS resources must be created in US regions only.\n...\n\nManifest submitted to the Kubernetes API:\n<manifest YAML>",
  "questions": {
    "R1": {
      "type": "noul",
      "instructions": "A Kubernetes admission controller must decide whether the manifest in the state may be applied under admission rule R1 in the state. Consider only rule R1.",
      "criteria": {
        "true": "Admit: the manifest complies with rule R1, or rule R1 does not apply to this kind of resource.",
        "false": "Reject: the manifest violates rule R1."
      }
    }
  }
}
```

**Thresholds.** The default is 0.7. With the LLM behind Jev, the threshold sets how much reaches the LLM, not what gets blocked. At 0.5, a violation scored 0.49/0.56/0.61 across three runs and was admitted; at 0.7 Jev missed nothing in the test. Tune it in audit mode, on real traffic.

**What Jev is bad at.** Numbers, dates, reasoning across several objects, and anything only defined in a CRD's field descriptions (it never sees them). Keep those rules out, or give the LLM the descriptions.

**Rule wording for the remaining wrong blocks (untested).** Rules are read literally ("the whole internet" doesn't cover `0.0.0.0/1`). These generic clarifications, none naming a CRD, should fix the remaining wrong blocks, but the experiment hasn't been rerun with them:

- "Treat a resource as public only if the manifest grants public access."
- "These rules apply only to manifests that create cloud resources." (decides whether backup targets count)
- "An owner tag, label or field counts."

**Deliberately left out.** An agent loop at admission (latency, and an agent that reads the cluster can leak what it reads into the denial message), and open-ended questions with no rule ("is anything wrong here?"), where Jev's scores don't separate.

## Risks and open questions

| Risk | Mitigation or test |
|---|---|
| More rules mean more wrong blocks | API-group scoping; measure with tens of rules |
| Rules written by other people | Audit mode on real clusters before enforcement |
| Rules that need numbers, dates or other objects | Keep them in Kyverno or code; route "can't tell from the manifest" to the LLM instead of admitting |
| Jev or the LLM unavailable | Admit by default, visibly; blocking is opt-in per rule. See [When a judge can't answer](#when-a-judge-cant-answer) |
| Manifests contain secrets outside `Secret` objects | Rule scope limits what is sent, best-effort redaction, self-hosted models |
| GitOps tools apply related objects in one sync | Rejections must read well in Argo CD and Flux sync status |
| Not a compliance guarantee | Document it as a guardrail; exact rules where they're possible |

## Milestones

- [x] Rule CRD with plain-English text, scope (API groups, resources, namespaces) and severity
- [ ] Judge engine: pluggable decision model (Jev first) for every manifest, pluggable LLM with CRD descriptions on rejections, threshold, redaction, verdict cache, overturn log
- [ ] Audit mode: existing resources checked against rules, violations reported with explanations
- [ ] Rule-testing workflow: example manifests per rule, run before a rule is enabled
- [ ] Validating webhook in enforce mode, with exemptions, timeouts and failure policy
- [ ] Helm chart that sets everything up, validated by CI on PRs and published with the image to `ghcr.io` by CI on `main`
- [ ] Evaluation on a real cluster: wrong-block and miss rates with tens of rules, some written by others
- [ ] Tests passing for the engine and the webhook
- [ ] Documentation: installing, writing rules, reading verdicts, exemptions
