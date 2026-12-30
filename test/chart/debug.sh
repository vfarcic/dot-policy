#!/usr/bin/env bash
# Shows the state of a cluster after a failure. install.sh and hack/evaluate-cluster.sh
# source it. "kubectl" has to be an array with the command and its first arguments. Nothing
# here may print the data of a Secret.

# show ARGUMENTS...: of kubectl.
show() {
  printf '\n--- kubectl %s\n' "$*"
  timeout 30 "${kubectl[@]:?}" "$@" 2>&1
}

show_everything() { # NAMESPACE
  local namespace=$1 kind pod previous
  printf '\n=== State after the failure\n'
  show get nodes,pods --all-namespaces --output wide
  show get events --all-namespaces --sort-by .metadata.creationTimestamp
  # One by one: a kind that isn't installed would hide the others.
  for kind in rules exemptions policyreports validatingwebhookconfigurations; do
    show get "$kind" --all-namespaces --output yaml
  done
  show --namespace "$namespace" get deployments,replicasets,services,endpointslices,networkpolicies,leases --output wide
  show --namespace "$namespace" describe deployments,pods
  if [[ ${scenario:-} == cert-manager ]]; then
    show --namespace "$namespace" describe issuers,certificates,certificaterequests
    show --namespace cert-manager logs --selector app.kubernetes.io/instance=cert-manager --tail 50 --prefix
  fi
  printf '\n--- entries of the Secrets, with their size\n'
  timeout 30 "${kubectl[@]}" --namespace "$namespace" get secrets --output json |
    jq --compact-output '.items[] | {name: .metadata.name, entries: (.data // {} | map_values(length))}'
  for pod in $(timeout 30 "${kubectl[@]}" --namespace "$namespace" get pods --output name); do
    show --namespace "$namespace" logs "$pod" --tail 300
    show --namespace "$namespace" logs "$pod" --tail 100 --previous
  done
  # Without kube-proxy no Pod reaches the API server, and nothing else says why.
  for previous in false true; do
    show --namespace kube-system logs --selector k8s-app=kube-proxy --tail 50 --prefix --previous="$previous"
  done
  # Deployments and Pods of the judges, whatever they are called
  show --namespace judges logs --selector judges=true --tail 50 --prefix
  printf '\n--- what the API server says about webhooks\n'
  timeout 30 "${kubectl[@]}" --namespace kube-system logs --selector component=kube-apiserver --tail 5000 | grep -i webhook | tail -n 50
}
