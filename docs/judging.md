# How manifests are judged

[Admission](admission.md), [audit](audit.md) and [`rule-test`](testing-rules.md) all judge in the same way. There are two judges: a classifier, also called decision model, and an LLM, which [can be left out](#without-the-llm).

1. The classifier scores the manifest against all rules that cover it, in one request. Scores at or above the threshold (0.7 by default) pass.
2. The LLM gets the rules with lower scores, together with the descriptions of the manifest's fields from its CRD. It confirms or overturns each one, with an explanation. Every overturn is logged, without the explanation, because that may quote the manifest. If the descriptions don't fit the LLM, it is asked again without them.

How often they are wrong is in the [README](../README.md#how-often-it-is-wrong).

## Outcomes

| Outcome | Meaning |
|---|---|
| `Passed` | The score reached the threshold |
| `Overturned` | The score was too low, but the LLM found no violation |
| `Violated` | The LLM confirmed the violation, or the score was too low and there is [no LLM](#without-the-llm) |
| `CouldNotJudge` | A judge failed. The verdict says which one and why; refusals (`Refused`) and answers that reached the token limit (`CutOff`) have their own reasons, because the manifest may have caused them. It never counts as a pass |
| `ManifestTooBig` | The manifest is too big to judge: over 128 KiB as YAML by default, before or after redaction, more than a model accepts, or built so that finding the secrets in it takes far too much work |
| `RulesTooBig` | The rules that cover the manifest are together [too big](rules.md#fields) for one request |

CRD authors are trusted: the LLM relies on the defaults that field descriptions document, so a false one ("always private") can get a violation overturned.

## Without the LLM

With `-without-llm`, or `judges.withoutLLM: true` in the chart, the classifier decides alone: every score below the threshold is a violation. Nothing is sent to an LLM, and no `OPENAI_API_KEY` is needed. The option is off by default, and a missing key doesn't switch it on.

You get faster and cheaper judgments, about 0.2 seconds and $0.00004 each in our evaluation. In exchange:

- **More manifests are rejected by mistake,** because nothing overturns a low score. These are the results for the same 56 manifests with a violation and 47 clean ones as in the [evaluation of the engine](../research/2026-12-judge-engine/README.md), in each of three runs:

  | | Violations let through | Clean manifests rejected |
  |---|---|---|
  | Classifier alone, threshold 0.7 | 0 of 56 | 9 of 47 |
  | Classifier alone, threshold 0.5 | 0 of 56 | 2 to 4 of 47 |
  | Classifier and LLM, threshold 0.7 | 1 to 2 of 56 | up to 1 of 47 |

  In a cluster, with [40 rules that were limited to their resources](../research/2026-12-cluster/README.md#the-classifier-alone), the classifier alone let nothing through and rejected 9 of 75 clean manifests at 0.7, and 4 of 75 at 0.5. With the LLM it was none.

- **Nobody explains why.** Rejections, warnings and reports name the rule and say that the classifier decided without an explanation.
- **The classifier sees no field descriptions from CRDs,** so it doesn't know defaults that only they document.

Therefore the default threshold is 0.5 instead of 0.7 then. A `-threshold` that you set still counts, and so does a rule's `thresholdPercent`: review both, because they now decide what is rejected and not what the LLM gets. **We chose 0.5 with the same manifests that we measured it on, so expect worse, and [test your rules](testing-rules.md) with `-without-llm`.**

Switching the option on or off judges everything again, also in [audits](audit.md#cost).

## Other models

- **LLM:** any OpenAI-compatible Chat Completions API that supports structured outputs works. Set its URL and model with `-llm-url` and `-llm-model`, or `judges.llm` in the chart.
- **Classifier:** there is only an adapter for Jev's API. `-jev-url` and `-jev-model`, or `judges.decisionModel` in the chart, set where it runs and which version. Another classifier needs a new adapter in Go.

So hosting both models yourself needs a classifier that offers Jev's API.

We tested only `jev-1.16.0` and `gpt-6-luna`. Scores of different models aren't comparable, so set the threshold for the one you use, and [test your rules](testing-rules.md) again.

API keys come only from the environment: `TYPESAFE_API_KEY` and `OPENAI_API_KEY`. The first is always needed, the second only for OpenAI's own URL, and not [without the LLM](#without-the-llm). With a key set, an `http` URL is refused unless it is explicitly allowed (`-allow-http`), which is meant for models inside the cluster. Without a key, `http` is accepted, and manifests are then sent unencrypted. The manager warns at startup about judges reached over `http`.

## Time limits

The manager judges at most 64 manifests at the same time; the others wait. A judgment that doesn't finish within 25 seconds, including the wait, is a judge failure. Identical manifests share a judgment, but not its deadline: if it runs out of time, those who came later get another one. A judge that answers with HTTP status 5xx is asked once more if there is time, after the seconds in its `Retry-After` header if it has one. One that answers with 429 isn't, whatever that header says.

## What is sent to the judges

Manifests leave the cluster unless both models are self-hosted. [Without the LLM](#without-the-llm), only the classifier gets anything. The text of the rules that cover a manifest is sent too, to both judges, and the LLM also gets field descriptions from the manifest's CRD. Neither is redacted, so don't put anything confidential there. A `Secret` is never sent. From other manifests, these are removed first:

- what Kubernetes maintains (`managedFields`, `uid` and similar, and `status` where it is a subresource) and the last-applied annotation
- values that look like secrets, replaced with `<redacted>`:
  - fields, environment variables, command-line flags and `name=value` text with names such as `password`, `token` or `apiKey`. In a list, the item after a flag such as `--token` is removed only if the list's name says that it holds a command line: `command`, `args`, `extraArgs`, `flags`, `options`, `runcmd`, `entryPoint` and similar
  - private keys in PEM format, also in base64
  - AWS keys, JWTs, bearer tokens, passwords in URLs, and tokens with a known prefix (GitHub, GitLab, Slack, Stripe and others)
  - CRD fields with `format: password`
  - the data of Secrets embedded in other manifests, or in strings that hold YAML or JSON
  - paths configured in addition

Each result lists the paths of the redacted fields, without their values.

What redaction guarantees:

- **It is bounded.** All work on a manifest is counted against one budget. A manifest that uses it up is refused with `ManifestTooBig`, and nothing of it is sent.
- **It replaces secrets where they are.** The rest of a string that holds YAML, JSON or a script stays as it was written.
- **A private-key header hides nothing by itself.** After a `BEGIN` line, only what looks like the lines of a key is hidden, however the lines are separated: escaped line breaks, quotes, comment signs, lists or `echo` commands. What separates them stays visible, except for white space and quotes, and so does every other item of a list. A `*` between two lines of a key can't be hidden that way.

What it doesn't guarantee:

- **It can't find every secret.** A password in a field called `note` is sent, and so is a private key that is compressed, encoded in base64 twice, URL-encoded (`%0A` between the lines) or split over several fields. In `["--token", "x"]`, `x` is sent if the list's name doesn't suggest a command line. If you can't accept that, cover only what may be sent, or host [both models](#other-models) yourself.
- The last line of a private key stays visible if it is under 20 characters and could be a name, or if the lines are numbered. The other lines are hidden. Conversely, random base64 of 40 characters or more shortly after a `BEGIN` line, such as a checksum, is hidden like a line of a key.
- In `name=value` text, a value without quotes ends at an escaped line break (`\n`), so that the lines after it stay visible. If a password contains those two characters, what follows them is sent. A password in a URL that contains them is sent as a whole.
- YAML and JSON inside strings are parsed four levels deep. Below that, and in text that isn't valid YAML, only known formats and `name=value` text are found.
- It also works the other way: the judges can't see a value that is redacted, so whoever writes a manifest can hide a value from the rules by giving it a name like `token`. In a list of arguments, `--token` hides the next item, unless that is only a little punctuation, such as `*`, or starts with `-`.

## Verdict cache

Verdicts are kept in memory, for up to 10,000 manifests and about 16 MiB by default, so that applying the same manifest again gives the same answer. Any change to the manifest, the rules, the thresholds, the models or the CRD's descriptions causes a new judgment. Failures aren't cached. A restart empties the cache, and replicas don't share it, so the answer can differ after a restart or on another replica. [Audit](audit.md#what-is-judged-again) remembers its verdicts separately, in the reports.

Changing anything, even an annotation, gets a new judgment. Since answers vary slightly, someone can retry a borderline violation that way until it passes. The cache stops only identical retries.
