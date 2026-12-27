# Rules

How to word a rule is in the [README](../README.md#writing-rules). This page has all fields.

A `Rule` is cluster-scoped. It holds the policy and the resources it covers ([sample](../config/samples/policy_v1alpha1_rule.yaml)):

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

## Fields

| Field in `spec` | Default | Values |
|---|---|---|
| `rule` | none, required | The policy in plain English |
| `match` | none, required | The resources it covers, see below |
| `severity` | `medium` | `low`, `medium` or `high`: how much a violation matters. Used only for reporting; it never affects admission |
| `mode` | `Audit` | `Audit` reports violations, and [warns](admission.md#warnings-from-rules-in-audit-mode) at admission, but never blocks. `Enforce` rejects at admission and reports what exists |
| `thresholdPercent` | the manager's `-threshold` (70) | 1 to 100: the score a manifest needs from the classifier to be admitted without asking the LLM. Higher values send more manifests to the LLM. [Without the LLM](judging.md#without-the-llm), lower scores are violations, and the default is 50 |
| `onJudgeFailure` | `Admit` | What happens at admission to a manifest that couldn't be judged, whatever the reason: `Admit` lets it through with a warning, `Block` rejects it, also when dot-policy is down. By default, somebody can therefore get around a rule on purpose. `Block` needs named API groups, not `*`. No effect in `Audit` mode. See [When there is no answer](admission.md#when-there-is-no-answer) |

| Field in `spec.match` | Default | Values |
|---|---|---|
| `apiGroups` | none, required | An exact group, `*.suffix` (one or more labels before the suffix, not the suffix itself), `""` for the core group, or `*` |
| `resources` | `["*"]` | Lowercase plural names, or `*` |
| `scope` | `*` | `*`, `Namespaced` or `Cluster` |
| `namespaces.exclude` | none | Namespace names, with `*` for any characters. Added to the system namespaces (`kube-system`, `kube-public`, `kube-node-lease` and dot-policy's own). Doesn't affect cluster-scoped resources |

A wildcard in `namespaces.exclude` lets anyone who can create a namespace with a matching name avoid the rule. With `sandbox-*`, that is anyone who can create `sandbox-x`.

`rule` can have up to 4000 characters, and each list in `match` up to 100 entries.

**All rules that cover a manifest go to the classifier in one request, and together they can be too big for it.** The limit is about 12,000 tokens, estimated at one for three characters, so about nine rules of the maximum length on one kind reach it, or two in a script such as Chinese. Then the manifest [isn't judged](admission.md#when-there-is-no-answer): by default, admission lets it through with a warning although `Enforced` is `True`, and audit counts the resources in `notJudged`. Shorten the rules, or let them cover less. At admission the rules of each `mode` count by themselves, in audits all together.

## What rules never cover

Even with `*`:

- `Secret` objects, Events and Leases
- everything in `authentication.k8s.io` and `authorization.k8s.io` (a `TokenReview` holds a live bearer token)
- everything in `policy.devopstoolkit.ai`, so that a badly worded rule can't reject the edit that fixes it
- policy reports (`wgpolicyk8s.io` and `openreports.io`), which are audit's own output
- subresources, such as `scale` and `exec`. The exceptions are those whose requests carry the whole object: `pods/ephemeralcontainers` (used by `kubectl debug`) and `pods/resize` are judged as `pods`. Requests to `status` of built-in kinds, `namespaces/finalize` and `certificatesigningrequests/approval` are judged if they also change something else, such as a label

A rule about replica counts therefore sees changes to a Deployment, but not `kubectl scale`. A `Rule` that names nothing but never-covered kinds or groups, such as `secrets` in the core group, is rejected.

[Audit](audit.md#what-isnt-judged) and [admission](admission.md#what-is-judged) each leave out some more, mostly what Kubernetes writes itself.

## Who should write them

**Only cluster administrators, or people you trust as much.** Whoever can write rules decides for the whole cluster:

- which manifests are sent to the providers, for example all ConfigMaps
- how many paid calls are made
- which changes are rejected, and whether anything is enforced at all

By default, only cluster administrators can. dot-policy comes with the ClusterRoles `dot-policy-rule-editor-role` and `dot-policy-rule-admin-role`: don't bind them to application teams. `dot-policy-rule-viewer-role` only reads.
