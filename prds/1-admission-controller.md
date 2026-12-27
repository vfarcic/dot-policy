# PRD #1: Admission controller for plain-English policies

**Issue**: [#1](https://github.com/vfarcic/dot-policy/issues/1)
**Status**: In progress
**Priority**: High
**Created**: 2026-12-26

## To be confirmed by the user

This is the only list of open choices. **The first table needs you:** the first release and the evaluation on a real cluster wait for it. Choices 1 to 48 are built and in use, so nothing waits for an answer there. The sections below have the reasons.

**Needs you, because nobody else can do or decide it:**

| What | Until then | Recommendation |
|---|---|---|
| The first release: merging to `main` publishes nothing until it is confirmed by hand | Nothing is published, and the publishing job fails for every merge | The three steps in [Releases](../docs/development.md#releases): confirm it, make both packages public, delete `hack/nothing-released-yet` |
| Renovate merges updates by itself, and every merge that changes the image or the chart is published. No check on a PR notices a malicious or broken update of what only `publish.yml` uses (login, Buildx, BuildKit, attest). A malicious Go module or base image gets into the image | It stays that way (`renovate.json`) | No automatic merge for what only `publish.yml` uses, and a waiting period (`minimumReleaseAge`) of some days for the rest |
| Anyone who can push to `main` can publish: the branch isn't protected | It stays that way | A ruleset in GitHub's settings that requires pull requests and their checks |
| Which rate limits your accounts at OpenAI and Jev have, and whether Jev counts requests that it refuses | One user may be able to keep others out for minutes | Compare them with [the numbers in the documentation](../docs/admission.md#rate-limits-of-the-providers) |
| Which cluster is used for "Evaluation on a real cluster" | The milestone waits | One with Crossplane, which also checks the limits for service accounts (choice 12) |

**Judging and admission** ([When a judge can't answer](#when-a-judge-cant-answer), [Webhook](#webhook)):

| # | Choice in use | Where to change it |
|---|---|---|
| 1 | What a Kubernetes controller creates is skipped only if the rule also covers the owner's kind. Otherwise it is judged | `match.CreatedFor` and the lists in `internal/match/kubernetes.go` |
| 2 | Requests to `status` and `finalize` that also change something else, such as a label, are judged | `match.StatusCarriesObject`, `match.Subresources` |
| 3 | Updates that only remove finalizers from an object that is being deleted are admitted | `judge.FinalizersRemoved` in `internal/webhook/submission.go` |
| 4 | An LLM that refuses, or whose answer is cut off or unusable, denies | `kindOfFailure` in `internal/webhook/outcome.go` |
| 5 | An LLM that takes too long for a flagged manifest admits it, with a warning, and audit follows | `kindOfFailure`, one line |
| 6 | Only a judge that failed by itself, or a classifier that didn't answer others, is evidence of an outage | `Failure.ProvesOutage` in `internal/judge/outage.go` |
| 7 | A provider's rate limit denies with "try again", also for what a cluster needs to recover, counts against the author's share, and is never retried | `ReasonRateLimited` in `kindOfFailure`, `isUnanswered` in the same file, `try` in `internal/judge/internal/api/api.go` |
| 8 | An account without credit is an outage, and so are HTTP 400 and rules that are too big for one request | `noCredit` in `internal/judge/internal/api/api.go`, `kindOf` and `kindOfFailure` in `outcome.go` |
| 9 | A mistake in dot-policy (a panic) while it works on a manifest denies | `recover` in `internal/webhook/submission.go`, `ReasonInternal` in `kindOfFailure` |
| 10 | Denials list the paths of redacted fields, without values | `denial` in `internal/webhook/message.go` |
| 11 | Rules in `Audit` mode aren't judged at admission, so they cause no warnings | `isEnforced` in `internal/webhook/` |
| 12 | Shares of the judges per user (4 at a time, 500 at once, then 2 per second) and per namespace for service accounts (8, 5,000, 5). Above them: "try again" | Flags `-admission-…`, defaults in `internal/webhook/webhook.go` |
| 13 | A request waits up to 20 s for its share, 10 s if the judges are the reason, and is answered within 27 s | `maxWait`, `patience`, `answerTime` in `internal/webhook/handler.go` |
| 14 | "Try again" says after how many seconds: 2 to 9 | `retry…` in `internal/webhook/message.go` |
| 15 | `onJudgeFailure: Block` can't be combined with the API group `*` | The validation on `RuleSpec` in `api/v1alpha1/rule_types.go` |
| 16 | `Block` has a fixed list of exceptions, and changes to dot-policy's own CRDs are never judged | `match.Recovery*` in `internal/match/kubernetes.go`, `internal/webhook/configuration.go` |
| 17 | Rules with `Block` that don't fit into the configuration are enforced, but don't block during outages | `maxExpression` in `internal/webhook/configuration.go` |
| 18 | No circuit breaker at admission | It would be new, in `internal/webhook/` |
| 19 | Memory for requests is limited and shared, 40 MiB is the biggest request, and manifests nested deeper than 1,000 levels are denied | `internal/webhook/pool.go`, `request.go`, `maxDepth` in `internal/judge/object.go` |
| 20 | The manager can't create the webhook configuration, only change it. dot-policy's namespace owns it, except with Argo CD | `isInArgoCD` in `internal/webhook/reconciler.go`, RBAC markers there |
| 21 | It watches the configuration to undo changes at once | The RBAC marker in `internal/webhook/reconciler.go` |
| 22 | Its own certificate is valid for 90 days | `certificateLifetime` in `internal/webhook/certificate.go` |
| 23 | Kubernetes 1.30 is the minimum. For versions that don't stream lists, they are read in pages | `kubeVersion` in the chart, `listInPages` in `cmd/policies.go` |
| 24 | How many Exemptions there are isn't limited. The documentation shows a ResourceQuota | It would be new; the size of one is limited in `api/v1alpha1/exemption_types.go` |

**Audit** ([Audit](#audit)):

| # | Choice in use | Where to change it |
|---|---|---|
| 25 | Reports use `wgpolicyk8s.io/v1alpha2`, not yet `openreports.io` | `internal/audit/report.go`, its RBAC marker and CRDs |
| 26 | The reports are also audit's memory. Without their CRDs nothing is judged | `internal/audit/store.go`, `subject.go` |
| 27 | Whoever can write reports can hide a violation until the next audit | `internal/audit/seal.go` keeps it from lasting longer |
| 28 | Audit's key and count are in the Secret of the webhook's certificate, so that no other permission is needed | `internal/audit/state.go` |
| 29 | An audit every hour, at most 1,000 judgments each and 5,000 a day, 5 per second | Flags `-audit-…`, `audit` in the chart |
| 30 | Half of the daily limit is a reserve for quiet namespaces | `shares` in `internal/audit/state.go` |
| 31 | Failures pause only their namespace. Five namespaces, or 20 that failed before, pause everything | `internal/audit/breaker.go` |
| 32 | Results that cost no judgment: at most 1,000 per namespace and 20,000 in all | `maxFreeInNamespace`, `maxFree` in `internal/audit/report.go` |
| 33 | An object is skipped only if it is what its owner describes. With a service mesh, every Pod is therefore judged | `internal/match/template.go`, `owners` in `internal/audit/kinds.go` |
| 34 | Some kinds that Kubernetes writes all the time are never audited | `maintained` in `internal/match/kubernetes.go`, `neverAudited` in `internal/audit/kinds.go` |
| 35 | An old violation stays, marked as outdated, until there is a new answer | `internal/audit/subject.go` |
| 36 | No watches: a changed resource is noticed by the next audit | `internal/audit/list.go`, `controller.go` |

**Rule testing** ([Rule testing](#rule-testing)):

| # | Choice in use | Where to change it |
|---|---|---|
| 37 | Mistakes in files stop the run before anything is paid for. A rule without a `reject` example is only a warning, unless `-fail-on-warnings` is set | `cmd/rule-test/load.go` |
| 38 | An example whose answer varies between repeats fails the test | `cmd/rule-test/report.go` |

**Helm chart and releases** ([Helm chart and releases](#helm-chart-and-releases)):

| # | Choice in use | Where to change it |
|---|---|---|
| 39 | Two replicas, spread over nodes if possible, with a PodDisruptionBudget, and no priority class | `charts/dot-policy/values.yaml` |
| 40 | Object names don't depend on the release, so there is one dot-policy per cluster | The chart's templates |
| 41 | Uninstalling keeps the CRDs, the rules and the reports | `charts/dot-policy/templates/crds.yaml` |
| 42 | The CRDs of policy reports aren't installed by default | `policyReports.installCRDs` in `values.yaml` |
| 43 | A ValidatingAdmissionPolicy lets the webhook configuration point only at dot-policy's own Service | `webhook.restrictAddress` in `values.yaml` |
| 44 | Moving from `config/` to Helm needs `--force-conflicts` for every upgrade | Nothing is built for it; see [Installing](../docs/installing.md#installing-over-an-existing-installation) |
| 45 | Every change to the image or the chart is released, at least as a patch version. `feat` raises the minor version, a breaking change the major one, or the minor one before 1.0.0. Only subjects of commits count | `bump` in `hack/release.sh` |
| 46 | The chart is `ghcr.io/vfarcic/charts/dot-policy`. It is the record of the last version, so there are no Git tags | `.github/workflows/publish.yml`, `hack/release.sh` |
| 47 | All checks except govulncheck run again before publishing, and image and chart get GitHub's signed attestations | `.github/workflows/publish.yml` |
| 48 | The publishing job doesn't use devbox, so Renovate can't update its Helm | `hack/install-helm.sh` |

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
| Only changes made by users are judged, whether made directly or through a tool such as Argo CD. Writes by Kubernetes' own components are skipped, except objects they create without an owner that the rule covers. Parts of a manifest that Kubernetes maintains are left out. See [What counts as a change](#what-counts-as-a-change) for the exact conditions | Kubernetes rewrites objects constantly. Judging those writes costs time and money, and a rejection would block Kubernetes instead of a person who can fix the manifest. Without the exception, a rule that names only `pods` could be avoided by creating a Deployment |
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
| The published chart in the registry is the record of the last version and its commit; there are no Git tags | The publishing job needs no permission to write to the repository |
| dot-policy creates and renews its own webhook certificates; cert-manager is optional | The chart works without anything else installed |
| CI on `main` publishes the image and the chart to `ghcr.io` when a merge changes either. They share one version | Merges that only change docs publish nothing |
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
  - subresources, such as `scale` and `exec`. The exceptions are `pods/ephemeralcontainers` (used by `kubectl debug`) and `pods/resize`: their requests carry the whole Pod, so they are judged as `pods`. Requests to `status`, `finalize` and `approval` of built-in kinds that change something else too are judged, see [What counts as a change](#what-counts-as-a-change)
- Rules about replica counts don't see `kubectl scale`: it sends a `Scale` object, not the manifest.
- A Rule that names nothing but never-judged kinds or groups is rejected. Mixed and wildcard rules are accepted.
- Upper limits: 4000 characters for `rule`, 100 entries for each list in `match`. All rules for a manifest share one request to the decision model, so one oversized rule could make every request too big.
- The webhook configuration is generated from the rules, so the API server doesn't call dot-policy for groups no rule covers. Kubernetes accepts only exact groups or `*`, so group wildcards are expanded from the installed CRDs and updated when CRDs are added.

#### What counts as a change

**What is compared:**

- Exactly these parts, which Kubernetes maintains, are left out:
  - In `metadata`: `managedFields`, `resourceVersion`, `generation`, `uid`, `creationTimestamp`, `deletionTimestamp`, `deletionGracePeriodSeconds` and `selfLink`.
  - `status`, but only for resources that have the `status` subresource. Elsewhere it is ordinary data that users can write, so it is judged like the rest.
- Everything else counts as a change, including labels, annotations, finalizers and owner references.
- On update, the webhook compares the old and the new object without the parts left out. If nothing else changed, it admits without judging.

**Who made the change:**

- Writes by Kubernetes' own components are skipped, except for some of the objects they create (next point). GitOps tools, Crossplane and other operators are not Kubernetes' own components: their writes are judged.
- When a Kubernetes controller creates an object, it is skipped only if its owner can be identified and the rule also covers the owner's kind (a Pod created for a ReplicaSet, by a rule that covers `replicasets`). Otherwise it is judged. This applies to each rule separately.
  - Without this, a rule that names only `pods` could be avoided by creating a Deployment.
  - An owner reference counts only if the controller that sent the request creates objects for that kind of owner (`match.CreatedFor`). The StatefulSet controller copies claim templates with everything users wrote there, so a reference to a Pod could otherwise hide a claim. With `system:kube-controller-manager`, which can be any controller, the rule must cover both kinds of owners that a claim can have.
  - A Pod only names the template of its ResourceClaims. What Kubernetes creates from one is therefore skipped by rules that cover `resourceclaimtemplates`, not by those that cover `pods`.
  - Some objects have no owner reference, such as the PersistentVolumeClaims from a StatefulSet's `volumeClaimTemplates` with the default retention policy. They are judged.
  - A short explicit list of objects is skipped regardless when Kubernetes creates them: the kinds that audit skips (see [Audit](#audit)), the `kube-root-ca.crt` ConfigMap and the `default` ServiceAccount. The list is in `internal/match/kubernetes.go`, for webhook and audit.
  - Remaining limit: a covered owner may never have been judged, because it predates the rule or was admitted during an outage. What is created for it is then skipped at admission, and only audit reports the violation.
- Kubernetes' own components are recognized only by the authenticated username in the admission request, matched against an exact list. The list includes the controllers' own service accounts and `system:kube-controller-manager`, which all controllers share on some clusters. These are never used:
  - anything in the object, such as owner references or manager names in `managedFields`, because users can set it
  - the `kube-system` service account group, because operators can run there too

**Audit** has no request to look at, so it sees neither the old object nor who wrote it. It leaves out the same parts, so a change in them alone doesn't cause a new judgment. It recognizes objects written by Kubernetes' own components by their controller owner reference, see [Audit](#audit), and only if they are what the owner describes: Pods, ReplicaSets and Jobs by their Pod template, and claims by name and content. A ReplicaSet without replicas may differ from its Deployment, but then describes no Pods: an object may only be skipped because of an owner that is judged itself, or that is skipped because of an owner that is. ControllerRevisions are skipped if their owner exists, because nothing runs from them.

**Two special cases:**

- Requests to `status` and `finalize` that also change something other than `status` are judged, for the built-in kinds for which Kubernetes allows that. Otherwise whoever may write these subresources could avoid rules about labels and annotations.
  - Checked with envtest on Kubernetes 1.37.0: requests to `status` of most built-in kinds can change labels, annotations, finalizers or owner references. So can `namespaces/finalize` and `certificatesigningrequests/approval`. For custom resources the API server drops such changes.
  - A match condition in the webhook configuration compares the metadata, so the API server doesn't call the webhook for ordinary status updates.
- Updates that only remove finalizers from an object that is already being deleted are admitted without judging. Otherwise an object that violates an enforced rule could be stuck in deletion.

### Judges

- **Decision model:** returns a score between 0 and 1 per rule. First adapter: Jev.
- **LLM:** confirms or overturns a rejection and explains it. First adapter: OpenAI-compatible, with configurable URL and model.
- **Threshold:** scores at or above it are admitted, lower ones go to the LLM. The default is 0.7. Scores of different models aren't comparable, so it is set with the decision model, with an optional override per rule (`spec.thresholdPercent`, 1 to 100). Expect to adjust it as we learn.

### When a judge can't answer

- **Decision model or LLM down:** admit, log it, count it in a metric, return an admission warning, and have audit recheck the resource. Never cache it as a pass. A rule can opt into blocking instead (`spec.onJudgeFailure: Block`; the default is `Admit`).
- **dot-policy itself down:** admit by default (webhook `failurePolicy: Ignore`). Kubernetes sets this per webhook, so rules that opt into blocking need a separate webhook entry.
- **The manifest is the cause** (too big to judge, or too much work to redact): deny with a clear message. Admitting it would be a way around the rules.
- **Outages admit, authors don't** (decided by the user). If the judges are really down, the default admits, visibly. Whatever the author of a request can cause must deny: a short client timeout, their own queue, a manifest that can't be read, an LLM that refuses or gives an unusable answer. **Admitting without a judgment requires evidence of an outage that this user could not have produced;** everything else denies with "try again". `internal/webhook/outcome.go` is the only place that decides which it is, and `TestOutcomes` fails when a judgment can end in a way that nobody decided on.
- **One user can't affect others** (decided by the user): not through memory, time, limits or the size of the configuration.

**What counts as evidence:**

- A judge that was asked about this manifest and failed by itself, with all the time it is ever given.
- For a request that had to wait: the decision model timed out or was unavailable for others, and that took at least half of the time of the slots, either those of its own share or all of them. Only the decision model counts, because no manifest influences how long it takes.
- Nothing else. In particular not that a provider's rate limit is reached, that time ran out, that the client is gone, that the LLM took too long for other manifests, or that there was a queue of working judges.
- The cost: while only the LLM hangs, a user who sends many flagged manifests gets some of them admitted and "try again" for the rest, also for manifests that comply.

**What the other failures mean:**

- In `Enforce` mode, a manifest is denied whatever `onJudgeFailure` says when the LLM refused (`Refused`) or its answer was cut off (`CutOff`). The author can provoke either, after the decision model has already flagged the manifest. The message says that it couldn't be reviewed. The same goes for an answer of the LLM that can't be used (`InvalidAnswer`). A violation without an explanation stays a violation.
- **An LLM timeout on a flagged manifest admits by default,** like any outage, if the LLM had its normal time. The warning says that the manifest may violate the rule, audit follows, and the metric has the reason `JudgeFailedFlagged`. The trade-off: a manifest built to need a lot of reasoning can get in this way until audit finds it. Denying would close that gap, but an outage of the LLM would then reject every flagged manifest, which in our evaluation were about 5 of 47 clean ones.
- **A provider's rate limit (HTTP 429) is no outage,** for either judge, neither for the manifest itself nor as evidence for others. It denies with "try again" and `Retry-After`, whatever `onJudgeFailure` says, because whoever sends many big manifests can use up the quota.
  - Such a judgment counts against its author's share, unlike one that ends in an outage. Providers may count what they refuse (OpenAI says so, Jev doesn't say), so an author who tries again at once could otherwise keep the quota used up for as long as they like. The cost: whoever sends a lot while others have used up the quota loses part of their own share.
  - A judge that answers 429 is never asked a second time, whatever its `Retry-After` says. Limits are per minute, so another attempt rarely helps. It would also double the requests that a share allows: in a simulation with a quota below the documented numbers, that was enough to keep it used up. At admission the client tries again, and audit does later. This also applies to `rule-test`, where an example is then `notJudged`.
  - The exceptions for what a cluster needs to recover don't hold for a rate limit: admitting a ClusterRole, for example, would be a way around the rules. The way out is `mode: Audit` or deleting the webhook configuration.
  - The cost: while the quota is used up, manifests of everybody are rejected with "try again", also those that comply. One user can then keep others out, unless the quota is above what the limits per user allow. [Admission](../docs/admission.md#rate-limits-of-the-providers) says how much that is. The quota for one user doesn't cover the service accounts that the same person can use: each namespace has a share of its own.
  - An account without credit, or at a spending limit, is an outage, or else everything would be rejected until somebody pays. OpenAI documents codes for it. An author who can spend all of a budget can cause it too, but slowly: the limits per user slow it down, and it shows on the bill.
  - Jev documents no code for credit, checked in December 2026. A 429 from it always counts as a rate limit.
- **HTTP 400 from a judge counts as an outage.** A wrong model name or key looks the same, and denying would then reject everything. A manifest that a provider refuses this way would be admitted, with a warning.
- **A mistake in dot-policy (a panic) while it works on a manifest denies,** because the manifest may be the cause. Before it knows that a rule covers the request, it answers with an HTTP error, and the failure policy decides.
- Denials list the paths of redacted fields, without values.

### Webhook

`internal/webhook` runs in the manager. [Admission](../docs/admission.md) explains it to users.

- **Rules in `Audit` mode aren't judged at admission,** not even for warnings. All rules of a manifest are judged in one request, but a low score for an audited rule would add a request to the LLM, and with it seconds and costs. It also means that a manifest is judged only against the `Enforce` rules that cover it, so a rule in `Audit` mode can't change an enforced answer.
- **`onJudgeFailure: Block` is rejected together with the API group `*`.** It could otherwise block kinds that nobody thought of while the cluster recovers.
- **Blocking has a fixed list of exceptions** (`match.Recovery*`): what nodes, networking and dot-policy itself need after an outage. For these, no answer means admitted, although the rule says `Block`. The documentation lists them. Users have to exclude network and storage components outside `kube-system` themselves.
- **Changes to the CRDs of `policy.devopstoolkit.ai` are never judged,** so that dot-policy can be repaired.
- **One share of the judges per user** (4 at a time, 500 at once, then 2 per second), and one per namespace for service accounts (8, 5000, 5). Above it a request is denied with "try again". Admitting would make flooding a way around the rules.
  - The numbers for service accounts are estimates: a bootstrap of 1,000 Crossplane resources with four or five writes each is about 5,000 judgments, and one judgment takes one to two seconds, so 8 slots allow about 5 per second. At the prices in [Cost](../docs/audit.md#cost), 5,000 judgments cost up to $2, per namespace and replica. Check it with Crossplane before a release.
  - Judgments without an answer don't use up a share, except for those that end in a provider's rate limit, and the two webhook entries of one request count once.
- **Waiting because the judges hang is an outage, waiting because of a flood is not.** [What counts as evidence](#when-a-judge-cant-answer) says how the two are told apart. With evidence, a request that got no slot is treated like an outage after 10 s, otherwise it is denied after 20 s. A manifest that got a slot of its share but none at the judges within their 25 s is treated the same way.
- **Identical requests at the same time share a judgment, never a decision.** The judgment belongs to none of them: it goes on when the first client is gone. Each request decides by its own timeout.
- **A client's timeout below what the judges may need denies** when it is the reason that there is no answer. The judgment goes on, so the next try finds it.
- **"Try again" has a `Retry-After`** of 2 s after a short timeout, 3 to 8 s for a queue, 5 to 9 s for a rate limit and 5 s when a rule blocks. client-go retries ten times before it shows the message, so longer times would look like a hang.
- **Memory is reserved before a manifest is read,** by its size: 1,000 times the size, up to 64 MiB, while it is read and prepared, which is what the worst manifests take. Of the 160 MiB for that, one user gets half. It is given back before the judges are asked. Waiting requests keep twice their size, up to 512 KiB, of 48 MiB, of which one user gets a quarter. What becomes free goes to those who use the least, and among equals to those whose last turn is longest ago, so several identities of one person can't keep others waiting for long by queueing a lot. Claims of up to 16 MiB pass bigger ones, and there is always room left for them; while a big one waits, they get 40 MiB together, so that it has a turn too. Objects are read as a stream, and only what can be judged is kept.
  - Requests of up to 40 MiB are read, which holds two objects of the API server's maximum with every character escaped. Finalizers can therefore be removed, and exempted resources are admitted unread. From an object with more than 10,000 finalizers, they can only be removed all at once.
  - Two versions of an object are compared by hashes, in linear time. An update that only changes the order of finalizers, or repeats some, is judged.
  - Manifests nested deeper than 1,000 levels are denied.
- **No circuit breaker,** unlike audit. Whoever can make the judges fail would otherwise switch off the rules for everybody.
- **Requests are answered within 27 s,** with `timeoutSeconds: 30`. If a judge takes longer, that is a judge failure.
- **Blocking rules that don't fit don't block.** The expression for them is limited to 90,000 of the 100,000 characters that the API server accepts. In the order of their names, rules that don't fit are left out of the blocking entry, and stay enforced. If the API server refuses a configuration, the manager writes it without the blocking entry, and if that fails too, only the certificate.
- **The condition `Enforced`** says whether a rule is enforced, and why not. The leader's webhook controller writes it, audit writes the rest of the status, and neither touches the other's part. It is derived from the configuration that the API server has now, not from what was true before, so it turns `False` if somebody empties the configuration and it can't be repaired, and `Unknown` if it can't be read. For 5 s after a change of the configuration it is `Unknown`, because nothing says when the API servers have noticed.
- **What was admitted without an answer is audited about a minute later.** The webhook sets `status.lastAdmittedUnjudged` in the rule, because only the leader audits. What is admitted while dot-policy is down is found by the next regular audit; the audit at its start finds it if all replicas were down.
- **The manager watches the webhook configuration,** so that changes are undone at once and not after up to a minute. That added the verb `watch`, for this one object that the manager could already read. Without the permission it looks once a minute.
- **The manager can't create the webhook configuration.** Deleting it is the way out of a locked cluster. dot-policy's namespace owns it, so it disappears with the namespace. The exception is Argo CD: it doesn't delete objects that have an owner together with their Application, so the configuration would stay behind and block. The manager recognizes Argo CD by what it uses to track objects and then sets no owner (`isInArgoCD` in `internal/webhook/reconciler.go`).
- **The certificate signs itself,** for 90 days. The API server is told to trust a new one before any replica serves it. With cert-manager, the CA that it injects is kept.
- **Kubernetes 1.30 is the minimum for the webhook,** because of match conditions. On older versions the manager removes the entries again and reports an error, and tries again after an upgrade.

Known limits:

- The webhook doesn't authenticate its callers, as is usual. Whoever reaches the port can cause paid calls under any username. A network policy is the remedy, but the API server often has no address or label to select.
- Several replicas have separate caches and limits.
- `Enforced` can't tell whether the API server reaches dot-policy.
- Whoever has the shares of 16 users, or of the service accounts of 8 namespaces, and manifests that the LLM needs too long for, can take all 64 slots at the judges. Others then get "try again", and nothing is admitted.
- A burst of one user can use up the quota at a judge's provider. Everybody then gets "try again", see [When a judge can't answer](#when-a-judge-cant-answer). The remedy is a quota above the limits, and an alert. OpenAI also refuses traffic that grows too fast, which no quota prevents.
- The schemas of CRDs in the cache take at most about 32 MiB, and manifests that wait don't hold one. What the API server sends is not in any memory budget: up to four whole CRDs are read at the same time, with all their versions. At most four manifests have a schema at the same time, or read it again because the cache has dropped it. Only built-in kinds never wait for that. Custom resources do, and so do kinds of aggregated API servers, because dot-policy has to ask to know that they have no CRD. With a slow API server, or with very big CRDs, a user who creates resources of more than 20 custom kinds delays the custom resources of others, and some get "try again". With CRDs of 1 MiB, others waited about 20 s in a measurement.
- `pods/binding` can add labels and annotations to a Pod and isn't judged. Usually only schedulers may use it.
- Cloud controller managers count as users.
- Whoever may update the webhook configuration can read all writes in the cluster. With the chart, a ValidatingAdmissionPolicy keeps dot-policy's own configuration from being used for that.
- An exemption covers a name, whatever the object with that name contains.
- An exemption or rule takes effect at admission after the caches have seen it, usually within a second. After a lost connection to the API server it can take up to about a minute longer, because client-go waits longer after each failure. An exemption that expires isn't affected: the time is checked at every request.
- Exemptions are looked up in an index by namespace, group, resource and name, at admission and in audits, because whoever writes them in one namespace is trusted only there. The manager's cache drops the metadata that nothing reads, which has no useful limit. How many exemptions there are has none either: the largest possible one is about 150 KB, and about 2,000 of those would still fill the container's 512 MiB where lists aren't streamed. The remedy is a ResourceQuota, which [Exemptions](../docs/exemptions.md#limiting-how-many-there-are) shows. Exemptions that all name the same resource are still read one by one for it, but only once for all rules: 5,000 of them with 50 rules each took 2 ms per request for that resource, and 6 ms with the longest names.
  - API servers that don't stream lists (Kubernetes 1.30, 1.31 and 1.33, or any with the feature gate `WatchList` turned off) send everything at once, so 300 exemptions with 1,500 labels each got the manager killed at its start. It therefore reads such lists in pages of 20 objects and trims each page before the next; the same 300 then took 160 MiB at most. This keeps Kubernetes 1.30 as the minimum. The alternative was to require 1.34, which can have the feature turned off too, and where client-go also asks for a whole list when streaming fails.
  - The index starts on every replica as soon as the API server answers, and with leader election the manager keeps trying until then. Without it, the manager exits after two minutes; the chart and `config/` turn it on. Until the index is filled, the replica isn't ready.

### Audit

`internal/audit` runs in the manager. [Audit](../docs/audit.md) explains it to users.

- **Reports use `wgpolicyk8s.io/v1alpha2`.** Checked in December 2026: Kyverno writes it by default, and `openreports.io` only with `openreports.enabled`, an alpha feature since 1.15. Policy Reporter reads both, whichever the cluster serves. The working group's repository says that the API moved to OpenReports, so a switch will come: the group, version and kinds are constants in `internal/audit/report.go`, but its RBAC marker and CRDs have to change too, and the switch judges everything again.
- **The reports are also the memory.** Audit may write only reports, Rule status and one Secret, so this is where verdicts survive a restart. Violations carry a fingerprint; what complies is a list of marks in an annotation, 24 bytes per resource, and is counted in `summary.pass` without a result of its own.
  - Without the reports' CRDs, or when a namespace's reports can't be written, nothing is judged there: it would be paid for again and again. A namespace whose reports can't be written affects no other one. Only if audit lacks the permission in general, which it checks with a `SelfSubjectAccessReview`, does it stop everywhere.
  - The fingerprint covers the redacted manifest, not the original. A changed secret causes no new judgment, since the judges never see it, and its hash doesn't end up in a report.
  - Results are spread over 1 to 64 reports by a hash of the resource, so that one change rewrites one report.
- **Nothing in the reports is believed that audit didn't write.** Users can write reports, so everything in them is sealed with a key (HMAC). A mark for what complies depends on the resource, the question and the number of rules; a violation's seal covers everything that was found about the resource. What is published for a violation can't be turned into a mark. What was edited is judged again.
  - What remains: a report writer can delete results until the next audit, cause paid judgments that way, and restore an old report, which holds real verdicts about the same manifest and rules.
- **The key is always there.** The manager makes it and keeps it in the Secret of the webhook's certificate, next to the count of judgments. That needs no additional permission, because the manager may already read and update this one Secret by name. A Secret of its own would be tidier but would need a permission for it. `DOT_POLICY_FINGERPRINT_KEY` is gone. The chart has to keep the Secret's content on upgrades, as for the certificate; losing it means that everything is judged again and that the count of the day starts at 0. The upgrade test has to check the key and the count too.
- **One audit covers all rules,** because they are judged together. A change of the rules interrupts a running audit and starts another one.
- **There is a limit per audit (1,000) and one per day (5,000).** Changes of rules and restarts don't reset the second one: it is counted in the Secret, 50 judgments in advance. It is a window that starts with the first judgment and lasts 24 hours, so two windows together allow nearly 10,000 within a short time. Admission isn't counted.
- **Half of the daily limit is a reserve for quiet namespaces,** those that have used less than 1% of it. It shrinks to nothing until the day ends, so that a cluster with one busy namespace can still use the whole limit. How much each namespace used is only in memory: a restart gives each its 1% again, but not more in total. Cluster-scoped resources count as a namespace. Not covered: somebody with 51 namespaces can use up the whole limit at once, one the free half and 50 their 1% each.
- **Failures pause the namespace they happen in,** after five without an answer. A judge counts as down for everybody when it fails in five namespaces without an answer in between, not counting those that were part of an earlier pause, or in 20 of any kind. An answer doesn't change which namespaces those are, because one namespace can have manifests that get answers and others that never do. They are forgotten after a day without failures, and by a restart. A real outage costs at most about 25 requests per try in this way, and another one within a day up to 100 per try, not in all, because the namespaces of the first one don't count. A try follows every pause, which grows up to the interval, and the daily limit still applies. In a simulation with 19 namespaces, an outage of 24 hours took 558 requests, and a second one 2,755. The limits of the approach: a user with 20 namespaces can cause general pauses again and again, and one with five namespaces a single one, plus another for every five new ones.
- **Objects that can't be sent to the judges and exempted ones** have at most 1,000 results per namespace and 20,000 in all, each of the two, because they cost no judgment and nothing else would limit them. The rest is only counted. All other results were paid for.
- **An audit first looks at everything and then judges,** in turns: one resource per namespace, the one that has waited longest. How long something has waited isn't stored, so chance decides after a restart. Alternatives were a fixed order, which starves what comes last, and random order alone, which gives no upper bound.
- **Memory is limited by bytes.** Lists are read as a stream, at most 4 MiB wait to be decoded, and one resource is decoded at a time. A page of 50 hostile ConfigMaps got the manager killed at 512 MiB; now it needs about 100 MiB. `GOMEMLIMIT` is the second line of defence.
- **The status says when it isn't current.** An audit that was cut off is noticed by the next one, since nothing can be written at the moment of a crash.
- **An old violation stays, marked as outdated,** while its resource waits for a new judgment. It also stays when a judge fails to judge it again, and then counts as a violation and as not judged. Otherwise a violation could disappear because a limit was reached or a judge was down. A resource that became too big to be judged is shown as that instead, because no answer will ever come.
- **Objects created by Kubernetes' controllers** are recognized by a controller owner reference to an object that exists, for a fixed list of pairs such as Pod and ReplicaSet. Users can write such references, so an object is skipped only if it is what its owner describes: Pods by their owner's template, ReplicaSets and Jobs by exactly that template, since nothing changes it on the way, PersistentVolumeClaims by their name and the claim template of the Pod or StatefulSet. ResourceClaims are always judged, because their Pod only names them: skipping them by name could show a violation as audited. **Later improvement:** compare them with the ResourceClaimTemplates that the same rule covers. The cost: Pods with injected sidecars and resized claims are judged one by one. All fields of a Pod's `spec` are compared, also those that a new version of Kubernetes brings, except for a list of what Kubernetes sets in ways that can't be recognized (`setByKubernetes` in `internal/match/template.go`; [Audit](../docs/audit.md#what-isnt-judged) has it for users). The volume of the service account's token and `JOB_COMPLETION_INDEX` must be exactly what Kubernetes writes. Requests, limits and `imagePullPolicy` may differ only in the direction in which Kubernetes changes them. `TestSomebodyIsJudged` tries every chain of owners, and `TestWhatKubernetesAdds` compares that with a real API server.
  - Owners are read once per audit, but judged later. One that changes in between can hide its Pods until the next audit, as any object can hide itself by changing for a moment. A ReplicaSet without replicas is skipped only if it also described no Pods when the owners were read.
  - What is remembered about owners is limited to about 32 MiB per namespace (`maxOwnerBytes`), and beyond that they describe nothing. The limit is per namespace so that one with many owners doesn't cause judgments in others. Several namespaces add up: about a dozen full ones would fill the container's 512 MiB, but take more than that in etcd.
  - **Later improvement:** judge one Pod for all Pods with the same owner and the same content, and use its verdict for the others. A Deployment with 50 replicas and a sidecar would cost one judgment instead of 50. It wasn't done with the comparison because it isn't small: verdicts are remembered per object and sealed with its name, so a group needs a mark of its own, and its hash has to cover labels and annotations but leave out what differs in every Pod, also in what the sidecar's webhook writes.
- **Never audited,** because Kubernetes writes them and they change constantly: Endpoints, EndpointSlices, ComponentStatuses, LeaseCandidates, PodCertificateRequests, IPAddresses, StorageVersions, CSIStorageCapacities, ResourceSlices and `*.metrics.k8s.io`. A rule that names one of them is never shown as completely audited. The same goes for the `kube-root-ca.crt` ConfigMap, whose changes Kubernetes undoes. The `default` ServiceAccount is judged: users can change it, and audit can't see who did.
- **Exempted resources** are results with `skip` and the exemption's reason. An audit runs when an exemption expires.
- **No watches on resources.** Lists, page by page, at every interval keep memory bounded and one user's rapid changes from causing a stream of calls. The cost: a violation is noticed up to one interval later.

Uninstalling the chart leaves the reports behind.

### Rule testing

`cmd/rule-test` runs the engine on example manifests. It is a separate binary, so the image and the chart hold only the manager. [Testing rules](../docs/testing-rules.md) explains how to use it.

- The expected answer is the folder, `admit/` or `reject/`. With several rules, `reject/<rule name>/` says which rule has to reject the example. Other rules may reject it too.
- A manifest is judged against all given rules that cover it, in one request, as at admission.
- Mistakes in files stop the run before any paid call. They include unknown fields in a Rule, as with `kubectl`, examples that no rule covers, and anything in a file that would otherwise be skipped silently, such as a second JSON object.
- A rule without a `reject` example of its own is only a warning, also when it covers another rule's examples. So are a rule that covers no `admit` example, empty folders, ignored files that look like manifests, and subfolders of the folder with CRDs. `-fail-on-warnings` treats them like mistakes in files; it is off by default.
- Files are treated as hostile, because CI runs on pull requests: only regular files of limited size, no links that leave the examples folder, and no text from them that a terminal or CI system could take for a command.
- CRD files need a group, a plural name and a valid scope. They can't define a kind twice or redefine a built-in one, which could turn off the namespace exclusions.
- An example that is unstable across repeats fails the test. An incomplete test (exit code 2) takes precedence over a failed one (1).
- Built-in kinds come from a table generated from the API server that envtest runs, so a test fails when a new Kubernetes minor changes it.
- **Known differences from admission** ([explained to users](../docs/testing-rules.md#differences-from-admission)):
  - Only the given rules are judged together. At admission it is every rule in `Enforce` mode that covers the manifest, which changes answers (see [Evidence](#evidence)), so rules that will be enabled together should be tested together.
  - The webhook gets objects after the API server has filled in defaults and pruned unknown fields of custom resources; the CLI judges the example as written.
  - An example without a namespace is matched as `default`, but the judges don't see one.
  - The cluster's namespace exclusions, including dot-policy's own namespace, and its extra redaction paths aren't known.
  - Mutating webhooks, exemptions, and skipped updates and writes aren't simulated.

### Helm chart and releases

- Any change to the image or the chart releases at least a patch version, whatever the commit type. Otherwise Renovate's `chore(deps)` commits, which include security updates, would never be published. Published tags are never overwritten.
- The chart refers to the image by version and digest.
- The chart creates the `Secret` for the certificate and audit's key, empty, and the webhook configuration, without webhooks in it. The manager fills in both.
  - Kubernetes can't limit `create` by name. This way the manager needs no `create`: it only updates the two by name, the `Secret` in dot-policy's own namespace.
  - Helm removes both on uninstall, so no webhook configuration stays behind that blocks requests.
  - Upgrading the chart must not empty what the manager wrote. The install test in CI checks it.
- Uninstalling the chart must not delete the user's Rules, and upgrading the chart must upgrade the CRDs. Helm does only one of them by itself: it never upgrades CRDs in `crds/`, and uninstalling deletes CRDs in templates, with every Rule.
- With cert-manager enabled, the manager and cert-manager must not overwrite each other's CA in the webhook configuration.
- The install test in CI uses fake judges, because pull requests from forks have no keys. It passed in KinD for `76a269c`: install, admission, audit, upgrade, uninstall and cert-manager. An upgrade from a published chart is untested, because there is none.
- Only the publishing job on `main` may write packages.
- **Two replicas by default,** with a PodDisruptionBudget and spread over nodes if possible. Any author of a rule can choose `Block`, without a change of the installation, and with one replica a drained node means that manifests are admitted unjudged, or blocked. The cost: separate caches and limits, so some manifests are judged twice, and one user can cause twice as many judgments. The priority class isn't set, because some clusters reject `system-cluster-critical` outside `kube-system`. Whoever uses `Block` should set it. `config/` has none of this.
- **Names don't depend on the release.** Rules are cluster-wide, so a second dot-policy would fight with the first one.
- **CRDs are templates with Helm's `keep` policy.** That is the only way to have both upgrades and an uninstall that keeps the rules.
- **The CRDs of policy reports are off by default.** If dot-policy brought them, installing Kyverno later would fail. With `lookup`, the chart leaves CRDs of others alone. Argo CD has no `lookup`, so there the option takes over what exists, which is documented.
- **The chart's CRDs and RBAC are generated from `config/`, the rest is compared by a test.** Generating everything would have made the templates unreadable.
- **Values aren't repeated from the manager:** what isn't set isn't passed, so its defaults hold.
- **A ValidatingAdmissionPolicy lets dot-policy's webhook configuration point only at its own Service.** It limits what is written, not who writes: a list of users would have to know Helm, Argo CD, cert-manager and administrators. It ignores deletions, so it can't lock anybody out.
- **The version is counted up from the latest published chart.** `feat` raises the minor version, a breaking change the major one, or the minor one before 1.0.0. 1.0.0 is a decision: the `version` in `Chart.yaml` is the lowest one that is published next.
- **The chart is pushed after the image,** so it marks a release as complete. A run that failed in between can be repeated. If another merge comes first, that one takes the next version and the image stays without a chart.
- **Somebody confirms the first release by hand.** ghcr.io gives the same answer for a package that doesn't exist and one that can't be read. Counting that as "nothing published" could overwrite versions, so it stops the publishing. The file `hack/nothing-released-yet` limits this to the first release: nothing else is published until it is deleted, and then the confirmation has no effect.
- **Whoever moves from `config/` to Helm needs `--force-conflicts` for every upgrade,** because `kubectl` stays an owner of the fields. Nobody has moved yet, so nothing more was built.
- **The publishing job doesn't use devbox,** because devbox's installers aren't pinned. It installs only Helm, by checksum. The price: Renovate can't update that one.
- **Only the subjects of commits decide the version.** `BREAKING CHANGE:` in the text doesn't count, because it can be a quote from a dependency's release notes.
- **All checks run again on `main` before publishing,** because two pull requests can break each other. govulncheck isn't among them: a vulnerability published overnight must not stop fixes.
- **Variables that Kubernetes sets for Services are ignored.** The Service `dot-policy-webhook` gave every Pod `DOT_POLICY_WEBHOOK_PORT=tcp://...`, which the manager read as `-webhook-port`, so it never started in a real cluster. The manifests now set `enableServiceLinks: false`, and the manager also ignores such a value, if it is a whole address, for installations with other manifests.
- **The chart is `ghcr.io/vfarcic/charts/dot-policy`,** because under the image's name both would have the same tag.
- **Image and chart get GitHub's signed provenance attestations.** That needs no keys, only two more permissions for the publishing job (`id-token`, `attestations`).
- **The fake judges are a program of their own** outside `cmd/`, which the image's build context doesn't include.

### Limits that are accepted

- **CRD authors are trusted.** The LLM relies on the defaults in field descriptions, so a false one ("always private") can get a violation overturned.
- **A borderline violation can be retried.** The verdict cache stops identical retries only: changing an annotation gets a new judgment, and answers vary slightly. Audit is the backstop.

### What leaves the cluster

- The text of the rules goes to both judges, and field descriptions from CRDs go to the LLM.
- Only resources that a rule covers are sent, without the last-applied annotation and the [parts Kubernetes maintains](#what-counts-as-a-change).
- Values are redacted on a best-effort basis: known formats (private keys, AWS keys, JWTs, tokens with a known prefix), field names such as `password` or `token`, CRD fields with `format: password`, and paths users add. A `<redacted>` marker shows the judge that a value was there.
- Secrets are replaced where they are. YAML and JSON in strings are parsed to find them, but never written back, so only the markers add to their size.
- Only what looks like a secret is hidden, not what surrounds it. Otherwise a fake private-key header in a comment would hide content from the judges. Keys are therefore recognized by their content, line by line.
- All work on a manifest counts against one budget. When it is used up, the manifest is the cause: it is refused like one that is too big, and nothing is sent.
- API keys go over https only. Plain http with a key has to be allowed explicitly, for models inside the cluster. Without a key, http is accepted, and manifests are sent unencrypted. The manager warns about judges reached over http at startup.
- Redaction can't find every secret. The documentation says so.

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

## Risks

| Risk | Mitigation or test |
|---|---|
| More rules mean more wrong blocks | API-group scoping; measure with tens of rules |
| Rules written by other people | Audit mode on real clusters before enforcement |
| Rules that need numbers, dates or other objects | Keep them in Kyverno or code; route "can't tell from the manifest" to the LLM instead of admitting |
| Jev or the LLM unavailable | Admit by default, visibly; blocking is opt-in per rule. See [When a judge can't answer](#when-a-judge-cant-answer) |
| Manifests contain secrets outside `Secret` objects | Rule scope limits what is sent, best-effort redaction, self-hosted models |
| GitOps tools apply related objects in one sync | Rejections must read well in Argo CD and Flux sync status |
| A malicious update or a push to `main` gets published | Two decisions for the user, see [the list at the top](#to-be-confirmed-by-the-user) |
| With `serviceMonitor.enabled`, Prometheus sends its token without checking the certificate of the metrics, which the manager makes at every start | Off by default. Possible later: with cert-manager, a certificate that Prometheus can check |
| Not a compliance guarantee | Documented as a guardrail; exact rules where they're possible |

## Milestones

- [x] Rule CRD with plain-English text, scope (API groups, resources, namespaces) and severity
- [x] Judge engine: pluggable decision model (Jev first) for every manifest, pluggable LLM with CRD descriptions on rejections, threshold, redaction, verdict cache, overturn log
- [x] Audit mode: existing resources checked against rules, violations reported with explanations
- [x] Rule-testing workflow: example manifests per rule, run before a rule is enabled
- [x] Validating webhook in enforce mode, with exemptions, timeouts and failure policy
- [ ] Helm chart that sets everything up, validated by CI on PRs and published with the image to `ghcr.io` by CI on `main`
- [ ] Evaluation on a real cluster: wrong-block and miss rates with tens of rules, some written by others
- [x] Tests passing for the engine and the webhook
- [x] Documentation: installing, writing rules, reading verdicts, exemptions
