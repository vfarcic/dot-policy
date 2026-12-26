# Plain-English admission rules: first experiment (2026-12-26)

The evidence behind [PRD #1](../../prds/1-admission-controller.md). Six plain-English rules, 115 manifests valid against real CRD schemas, judged by Jev, gpt-6-luna, and Kyverno policies that gpt-6.2-sol wrote per kind. No cluster: manifests were judged directly. Full write-up and results: [RESULTS.md](RESULTS.md).

## Files

| File | What |
|---|---|
| `rules.json` | The six rules |
| `gen.py` | Generates `manifests/` and `labels.json` (expected verdict per rule) |
| `crds/` | CRD schemas the manifests are validated against (Crossplane AWS v2.11.0, GCP v3.2.0, Azure v3.0.0; ACK s3 v1.17.0, rds v1.16.1, ec2 v1.28.0; CloudNativePG v1.31.0; two made-up `platform.acme.io` CRDs) |
| `validate.py`, `flatten.py`, `fields.py` | Schema validation and field listing |
| `judge.py` | Jev (one rule per request, 3 repeats) and gpt-6-luna, per pair; writes `results/runtime.jsonl` |
| `judge_multi.py` | Jev with all rules in one request; writes `results/multi.jsonl` |
| `compile.py` | gpt-6.2-sol writes Kyverno policies per kind into `policies/` |
| `kyv.py` | Runs Kyverno per manifest; writes `results/kyverno.jsonl` |
| `analyze.py` | Scores every judge; pass API groups to exclude to simulate CRDs installed after compiling |
| `cascade.py` | Simulates Jev first, then the LLM only on Jev's rejections, from the existing results |

## Reproducing

Requirements: Python 3 with PyYAML 6.0.3, the Kyverno CLI 1.17.0 in `bin/kyverno`, and `TYPESAFE_API_KEY` and `OPENAI_API_KEY` in the environment.

```sh
python gen.py
python validate.py
python judge.py
python judge_multi.py
python compile.py
python kyv.py
python analyze.py
python analyze.py services.k8s.aws,platform.acme.io
python cascade.py .
```

The results in `results/` are from the run on 2026-12-26; judges are not fully deterministic, so a rerun differs slightly.
