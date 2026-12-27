# Exemptions

An `Exemption` keeps rules from being applied to specific resources, at admission and in audits ([sample](../config/samples/policy_v1alpha1_exemption.yaml)):

```yaml
apiVersion: policy.devopstoolkit.ai/v1alpha1
kind: Exemption
metadata:
  name: legacy-bucket
  namespace: prod
spec:
  rules: [aws-us-only]
  resources:
    - apiGroup: s3.aws.m.upbound.io
      resource: buckets
      name: legacy-eu
  reason: Holds data that has to stay in the EU until the migration ends.
  expiresAt: "2027-06-30T00:00:00Z"
```

## What they cover

- It covers only resources in its own namespace. Cluster-scoped resources can't be exempted.
- Rules and resources are exact names, without wildcards. Resources with a generated name can't be exempted.
- It covers names, not objects or contents. An exempted resource can be changed in any way, or deleted and created again with other content, and stays exempted. The same goes for a rule that is replaced by another one with the same name. Set `expiresAt` to limit that.
- What a controller creates for an exempted resource isn't exempted. If a rule covers only `pods`, exempting the Deployment has no effect.
- `reason` is required and shown in policy reports, where the resource has the result `skip`.
- After `expiresAt`, changes are judged again, and an audit follows at once. Without it, the exemption is valid until it is deleted.

## Who should write them

Whoever can write exemptions decides what the rules don't apply to. No default role allows it. dot-policy comes with ClusterRoles for it: bind `dot-policy-exemption-editor-role` with a RoleBinding, in the namespaces somebody is responsible for, and not to those who deploy there.

## Limiting how many there are

Many exemptions in one namespace don't slow down the others. But the manager keeps all of them in memory, without their labels and annotations: one takes about 1 KB, and at most about 150 KB if it names 100 resources with the longest possible names. dot-policy doesn't limit how many there are. If the API server doesn't stream lists (Kubernetes 1.30, 1.31 and 1.33, or any with the feature gate `WatchList` turned off), about 2,000 of the largest ones can fill the manager's 512 MiB when it starts.

If you don't trust everybody who can write them that far, limit the number with a ResourceQuota in their namespace:

```yaml
apiVersion: v1
kind: ResourceQuota
metadata:
  name: exemptions
  namespace: prod
spec:
  hard:
    count/exemptions.policy.devopstoolkit.ai: "100"
```
