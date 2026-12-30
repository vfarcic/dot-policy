# Development

[Devbox](https://www.jetify.com/devbox) provides the tools. The commands in this table need no cluster, API keys or `USE_VALS`. The chart is also installed in a KinD cluster, but only by CI, on GitHub's runners. The only thing that creates one on your machine is [the evaluation in a cluster](#evaluation-in-a-cluster).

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

The webhook has a test that sends random sequences of requests, with duplicates, dropped connections, short timeouts and judges that are slow or down, and checks that by default only what the judges found to be a violation is rejected, that nothing is admitted without a judgment or a warning, that a rule with `Block` lets in only what complies, and that rules in `Audit` mode only warn. It runs in simulated time, so thousands of sequences take seconds. After a change to `internal/webhook`, run more than the usual 300, and use `-first-seed 7 -seeds 1` to repeat the one called `TestGenerated/7`:

```sh
KUBEBUILDER_ASSETS=$(ls -d "$PWD"/bin/k8s/$(sed -n 's/^ENVTEST_K8S_VERSION ?= //p' Makefile)-*) \
  devbox run -- go test ./internal/webhook -run 'TestGenerated$' -first-seed 1000 -seeds 5000
```

Audit has a test that does random things to objects, rules, judges and reports, also while an audit runs, and checks that nothing is shown as compliant that wasn't judged so. After a change of how verdicts are remembered, run it with more sequences than the usual 16. Each takes two to three seconds. A sequence depends only on its seed, except for every fourth one, which judges several objects at the same time. `-first-seed 7 -seeds 1` repeats the one called `TestGenerated/7`:

```sh
KUBEBUILDER_ASSETS=$(ls -d "$PWD"/bin/k8s/$(sed -n 's/^ENVTEST_K8S_VERSION ?= //p' Makefile)-*) \
  devbox run -- go test ./internal/audit -run TestGenerated -first-seed 100 -seeds 100 -timeout 20m
```

## Evaluation

`cmd/evaluate` judges the 115 manifests in `research/2026-12-admission` with the real judges and compares the verdicts with their labels. **It makes paid calls**, so no other command or CI job runs it. `-max-calls` is a hard limit on requests, 20 unless you raise it. One run over all manifests takes about 190 requests and cost about $0.03 in December 2026.

```sh
# A few manifests first
USE_VALS=true devbox run -- go run ./cmd/evaluate -limit 5
# Everything, three times
USE_VALS=true devbox run -- go run ./cmd/evaluate -repeats 3 -concurrency 12 -max-calls 690 -out research/<date>-<name>
```

The latest results are in [research/2026-12-judge-engine](../research/2026-12-judge-engine/README.md). Run it after changing a prompt, a model or how fields are described.

### Evaluation in a cluster

`hack/evaluate-cluster.sh` creates a KinD cluster, installs the chart and the image of your checkout, sends the 220 manifests of [research/2026-12-cluster](../research/2026-12-cluster/README.md) to admission and audit, compares the answers with the labels, and deletes everything it made. It needs Docker, 4 GiB of free memory and 10 GiB of disk. If other KinD clusters run on the machine, `fs.inotify.max_user_instances` may have to be higher than the usual 128: [KinD recommends 512](https://kind.sigs.k8s.io/docs/user/known-issues/#pod-errors-due-to-too-many-open-files). Otherwise the run can fail in "Installing dot-policy", with "too many open files" from kube-proxy in `failure.log`.

```sh
# With fake judges. Free, and only a test of the evaluation itself
devbox run -- hack/evaluate-cluster.sh
# Real judges, a few manifests first: about 28 calls, at most 100 and $0.10
USE_VALS=true devbox run -- hack/evaluate-cluster.sh --real-judges --scenarios scoped,without-llm-50 \
  --only a-s3-bucket-nonus,a-s3-bucket-us,h-sg-ssh-half-internet,d-adb-tokyo-xlarge,w-deployment-ok,w-deployment-careless,k-config-password,r-role-read-secrets,x-rds-prod-one-day,n-ingress-tls-allows-http
# Everything
USE_VALS=true devbox run -- hack/evaluate-cluster.sh --real-judges --max-calls 4500 --max-cost 1.70 \
  --scenarios six:3,wide:2,scoped:3,without-llm-50,without-llm-70,warn,audit
```

- **`--real-judges` makes paid calls.** The last command needs about 3,550, for up to $1.68 by our estimate. In December 2026 it cost $0.64 and took 65 minutes. The script says before each run what it expects, and refuses if that is above `--max-calls`.
- **`--max-calls` and `--max-cost` are hard limits,** 100 calls and $0.10 unless you raise them. All calls go through a proxy in the cluster (`test/evaluation/meter`), which counts them and refuses the next one that could exceed a limit. Then the run fails. Costs are tokens times the list price of December 2026. For all input of the LLM that is the higher price of what OpenAI writes to its cache ($0.125 per million tokens instead of $0.10), so the bill should be lower. **Every run counts from 0:** before you repeat one, lower its `--max-cost` by what you already spent.
- **It touches nothing else.** The cluster is called `dot-policy-eval-` and a random number, and has its own kubeconfig in `bin/`. Cluster, images and files are also deleted after a failure or Ctrl+C. After `SIGTERM` to the script alone, that only starts when the current step ends, which can take 30 minutes during audit. If the script is killed with `SIGKILL`, look for leftovers with `kind get clusters`.
- **`--keep`** keeps the cluster and prints the commands to use and delete it. With real judges, your API keys are in it.
- Results go to a new folder in `bin/`, or to `--out`, which has to be new or empty. After a failure, `failure.log` there has the state of the cluster, without the contents of Secrets.

`devbox run test` tests the script with stand-ins for Docker, KinD and the others, so CI never creates this cluster. It also sends all manifests to envtest, and fails if the API server refuses one or if the judges would get two equal ones.

## Documentation

The README is for new users, and `docs/` has the details. `TestDocumentation` in `test/chart` checks them: links and anchors, YAML examples against the API server or the chart's schema, and the names of flags, chart values and metrics. Commands that need a cluster aren't tested there.

## The Helm chart

`charts/dot-policy` and `config/` describe the same installation. The chart's `files/` are generated from `config/`, and `TestMatchesConfig` in `test/chart` compares everything else, such as flags, names, security settings and limits. Whatever may differ is listed there. After a change of one, change the other.

- `charts/dot-policy/ci/` has values for tests. Add new ones to `all-values.yaml`: `TestValues` checks that the API server knows every field and the manager every flag.
- `TestStarts` runs two real managers with the chart's flags, permissions and the variables Kubernetes sets for its Services, and `TestFromConfig` does so with `config/`. The image, probes, DNS and the network are only tested in CI.
- `test/chart/install.sh` runs in CI: with fake judges (`test/fakejudges`), it installs, upgrades and uninstalls the chart in KinD, upgrades from the latest published chart, and tries cert-manager. If a step fails, the end of its log has the state of the cluster, without the contents of Secrets.

## Releases

A merge to `main` publishes the image and the chart with one version if something in either changed, after all checks have passed again. Documentation, tests and the command-line tools don't count. `hack/release.sh` decides it from what is in the registry:

- Every release is at least a patch version, whatever the commits say, so that updates of dependencies are published. `feat:` raises the minor version, and `!` after the type the major one, or the minor one before 1.0.0. Only the subjects of commits that changed the image or the chart count, not `BREAKING CHANGE:` in the text, which can be a quote from a dependency's release notes.
- To jump ahead, for example to 1.0.0, set `version` in `charts/dot-policy/Chart.yaml`. Otherwise leave it alone.
- Published versions aren't overwritten: `hack/release.sh` checks it again right before each push, and a registry that can't be read stops the run. Only the confirmed first release accepts one, until `hack/nothing-released-yet` is deleted. A failed run can be repeated: it goes on with the image it has already published, unless a later merge was released since.
- **The first release has to be confirmed,** because ghcr.io doesn't say whether a package is missing or can't be read. Until then every run on `main` fails in "Decide what to publish". Run it once by hand: `gh workflow run publish.yml --ref main -f first_release=true`. If that run fails, repeat it, but never start or repeat it once it has succeeded.
- **Then make both packages public,** `dot-policy` and `charts/dot-policy`, in their settings on GitHub. New packages are private, so nobody else can install them.
- **Then delete `hack/nothing-released-yet`** in a pull request, and the sentences in the README's "Status" that say that nothing is published and that upgrades from a published chart are untested. Until that is merged, all other runs on `main` fail, so it can't be forgotten; what they didn't publish is in the next release. From then on, `first_release` has no effect, also in repeated runs, and CI fails if it can't read the published chart to test upgrades. Until then it skips that test with a warning. The pull request itself therefore fails if the packages aren't public. In the same pull request, not later, remove what only served the first release: the input `first_release` and `FIRST_RELEASE` in `publish.yml`, `confirm` and `first` in `hack/release.sh`, and the exception in `test/chart/install.sh`, each with its tests. Otherwise the confirmation would count again if the file came back, for example with a revert.
- Releases have no Git tags. The chart says which commit it is from: `helm show chart oci://ghcr.io/vfarcic/charts/dot-policy | grep revision`.
- Images are for amd64 and arm64. Image and chart have a signed provenance attestation.

## CI and updates

CI runs the same commands through devbox, builds the image, checks that it starts and [installs the chart](#the-helm-chart). It also runs govulncheck every week. Renovate merges its own minor, patch, pin and digest updates once every check has passed; major updates, and new Python minors, are merged by hand.

Renovate doesn't track these pinned versions, so check them for updates by hand:

- `KUSTOMIZE_VERSION`, `CONTROLLER_TOOLS_VERSION` (controller-gen) and `GOVULNCHECK_VERSION` in `Makefile`
- the logcheck plugin (`sigs.k8s.io/logtools`) in `.custom-gcl.yml`
- Helm for the publishing job, with its checksum, in `hack/install-helm.sh`
- the Kyverno CLI and its nixpkgs revision in `kyverno/flake.nix`

`internal/kinds/builtin.txt` lists the kinds Kubernetes serves. The tests fail when a new Kubernetes minor changes them: run `make kinds` and commit the result. They also fail when it adds or removes a controller: update the list in `internal/match/kubernetes.go`.

`make help` lists everything else. `make install`, `deploy`, `uninstall` and `undeploy` act on the cluster your current kubeconfig context points at.
