# Testing rules

`rule-test` judges example manifests with your rules and compares the answers with the ones you expect. It needs no cluster, so rules can be tested before they are enabled, and in CI. **It makes paid calls** to the judges: one per example, and another one when the score is low. The examples are sent to the judges like any other manifest, [without what looks like a secret](judging.md#what-is-sent-to-the-judges).

```sh
go install github.com/vfarcic/dot-policy/cmd/rule-test@<commit>
set -a && . ../judges.env && set +a # TYPESAFE_API_KEY=... and OPENAI_API_KEY=..., outside the clone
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

The example is in this repository, so run it in a clone. There, `go run ./cmd/rule-test` works without installing anything.

## Writing examples

The folder says what the answer should be ([example](../examples/databases-stay-internal)):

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

## Differences from admission

A passed test doesn't mean that the webhook will give the same answers:

- **Rules affect each other.** At admission, a manifest is judged against all rules in `Enforce` mode that cover it in one request, and against those in `Audit` mode in another. In audits it is all rules together. Which rules are together changes some answers. Testing one rule alone isn't the same, so pass all rules that will be enabled together.
- **Defaults are missing.** The API server fills them in before the webhook sees an object. Write out a default if the rule depends on it.
- **Unknown fields are judged.** Examples aren't validated against their schemas. In a cluster, unknown fields of custom resources are removed first, so a misspelled field can decide a verdict here but not there.
- **The namespace can be missing.** A namespaced example without one is matched as if it were in `default`, but the judges don't see a namespace. At admission they do. Set it if a rule is about namespaces.
- **The cluster's settings aren't known.** Only `kube-system`, `kube-public`, `kube-node-lease` and what the rules exclude are left out, not dot-policy's own namespace or changes to the default list. Redaction paths configured in the cluster don't apply either, so the judges may see values here that they don't see there.
- **Only judging is tested.** Mutating webhooks, exemptions, and updates or writes that admission skips aren't simulated. `mode`, `severity` and `onJudgeFailure` have no effect.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Every example got the expected answer |
| `1` | At least one didn't, in at least one of the repeats |
| `2` | The test is incomplete: wrong usage, a mistake in a file, or an example that couldn't be judged, for example because a judge was down or the call limit was reached. It takes precedence over `1` |

## Settings

Flags go before the rule files. Each can also be set with an environment variable, `DOT_POLICY_` and the name in capitals: `DOT_POLICY_LLM_URL` for `-llm-url`. Flags win. API keys come only from `TYPESAFE_API_KEY` and `OPENAI_API_KEY`. The most important ones (`rule-test -help` lists all):

| Flag | Default | |
|---|---|---|
| `-examples` | none, required | The folder with `admit` and `reject` |
| `-crds` | none | The folder with CRDs |
| `-output` | `text` | `text`, or `json` for other programs |
| `-fail-on-warnings` | `false` | Treat [warnings](#writing-examples) like mistakes in files |
| `-repeats` | `1` | How often to judge each example. About 2% of answers vary between runs; an example that gets the expected answer only sometimes is reported as unstable and fails the test |
| `-max-calls` | `100` | Hard limit on requests to both judges together |
| `-without-llm` | `false` | Test without the LLM, if the cluster [judges without it](judging.md#without-the-llm). Needs no `OPENAI_API_KEY` |
| `-threshold` | `0.7`, or `0.5` with `-without-llm` | For rules without `thresholdPercent`. Use what the cluster will use |
| `-jev-url`, `-jev-model`, `-llm-url`, `-llm-model` | Jev and OpenAI | Which models to use |
| `-jev-timeout`, `-llm-timeout` | `5s`, `18s` | Limits for one request. Raise them for slow self-hosted models; the limit for a whole judgment grows with them |

## In CI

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
