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

Planning. See the PRDs:

| PRD | Status |
|---|---|
| [#1 Admission controller](prds/1-admission-controller.md) | Planned |
| [#2 Scanner](prds/2-scanner.md) | Placeholder, after #1 |

## License

[Apache-2.0](LICENSE)
