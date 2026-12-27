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

In development: the `Rule` kind exists, but nothing judges manifests yet. See the PRDs:

| PRD | Status |
|---|---|
| [#1 Admission controller](prds/1-admission-controller.md) | In progress |
| [#2 Scanner](prds/2-scanner.md) | Placeholder, after #1 |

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
- subresources, such as `status`, `scale` and `exec`. The exceptions are `pods/ephemeralcontainers` (used by `kubectl debug`) and `pods/resize`: their requests carry the whole Pod, so they are judged as `pods`

For some built-in kinds, requests to `status` or `finalize` can also change labels or annotations: `namespaces/status` and `namespaces/finalize`, for example. Anyone allowed to write those subresources can avoid rules about labels and annotations.

A rule about replica counts therefore sees changes to a Deployment, but not `kubectl scale`. A `Rule` that names nothing but never-covered kinds or groups, such as `secrets` in the core group, is rejected.

`rule` can have up to 4000 characters, and each list in `match` up to 100 entries.

## Development

[Devbox](https://www.jetify.com/devbox) provides the tools. Nothing below needs a cluster, API keys or `USE_VALS`.

| Command | What it does |
|---|---|
| `devbox run build` | Regenerates code and manifests, builds `bin/manager` |
| `devbox run test` | Unit tests, and tests of the CRD and of starting the manager against a local kube-apiserver and etcd (envtest, downloaded to `bin/`) |
| `devbox run lint` | Checks that versions kept in several files agree (`hack/check-versions.sh`) and that `config/default` builds with Kustomize, then runs golangci-lint and actionlint. The first run builds golangci-lint with the plugins in `.custom-gcl.yml`, which takes longer |
| `devbox run vulncheck` | govulncheck: known vulnerabilities in dependencies and the Go standard library that the code can reach. Needs network access |
| `devbox run generate` | Regenerates the CRD and deepcopy code. Run it after changing `api/` and commit the result; CI fails if it is out of date |

CI runs the same commands through devbox, builds the image and checks that it starts. It also runs govulncheck every week. Renovate merges its own minor, patch, pin and digest updates once every check has passed; major updates, and new Python minors, are merged by hand.

Renovate doesn't track these pinned versions, so check them for updates by hand:

- `KUSTOMIZE_VERSION`, `CONTROLLER_TOOLS_VERSION` (controller-gen) and `GOVULNCHECK_VERSION` in `Makefile`
- the logcheck plugin (`sigs.k8s.io/logtools`) in `.custom-gcl.yml`
- the Kyverno CLI and its nixpkgs revision in `kyverno/flake.nix`

`make help` lists everything else. `make install`, `deploy`, `uninstall` and `undeploy` act on the cluster your current kubeconfig context points at.

## License

[Apache-2.0](LICENSE)
