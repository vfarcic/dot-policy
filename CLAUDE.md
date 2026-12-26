# dot-policy

Kubernetes policies written in plain English: a fast classifier (Jev) judges each manifest against the rules for its API group, and an LLM confirms or overturns rejections and explains them. See `README.md`.

## Where things are

- `prds/`: one PRD per GitHub issue labeled `PRD`. Start with `prds/1-admission-controller.md`; `prds/2-scanner.md` is a placeholder for after #1.
- `research/2026-12-admission/`: the experiment behind PRD #1 (rules, manifests, scripts, raw results, `RESULTS.md`). Use it as the baseline evaluation: new judging code should do at least as well on these manifests.

## Conventions

- Pin dependencies to concrete versions, never `latest`.
- Kyverno and Alertmanager are complements, not competitors: rules that can be written exactly belong there.

## Secrets

`TYPESAFE_API_KEY` and `OPENAI_API_KEY` live in Google Cloud Secret Manager. `.env.vals.yaml` maps each variable to its secret; it holds references only and is committed. `USE_VALS=true devbox shell` (or `devbox run`) loads them into the environment through `vals`, using your Google Cloud credentials. Never commit or print the values.
