#!/usr/bin/env bash
# Installs the chart in a KinD cluster and checks that everything works together. Only for
# CI's runners: it needs a cluster that is thrown away. The images dot-policy:ci and
# fake-judges:ci have to exist.
#
#   install.sh pull-request   installs the chart, upgrades it to itself with other values
#                             and uninstalls it while dot-policy is down
#   install.sh published      upgrades from the latest published chart, if there is one
#   install.sh cert-manager   installs it with cert-manager and a ServiceMonitor
set -Eeuo pipefail
cd "$(dirname "$0")/../.."

# renovate: datasource=github-releases depName=cert-manager/cert-manager
cert_manager_version=v1.22.0
# renovate: datasource=github-releases depName=prometheus-operator/prometheus-operator
prometheus_operator_version=v0.96.0

cluster=dot-policy-ci
namespace=dot-policy-system
published_chart=oci://ghcr.io/vfarcic/charts/dot-policy
explanation="The fake judge found the word it looks for."
pull_request=(charts/dot-policy --values test/chart/values.yaml
  --set "image.repository=dot-policy,image.tag=ci,image.pullPolicy=Never")

if [[ ${GITHUB_ACTIONS:-} != true || ${RUNNER_ENVIRONMENT:-} != github-hosted ]]; then
  echo "install.sh runs only on GitHub's runners." >&2
  exit 1
fi

work=$(mktemp -d)
step=starting
log() { step=$*; printf '\n=== %s\n' "$*"; }
fail() { echo "::error::$*"; exit 1; }

# show COMMAND...: for the log of a failure. Nothing here may print the data of a Secret.
show() {
  printf '\n--- %s\n' "$*"
  timeout 30 "$@" 2>&1
}

show_everything() {
  local kind pod
  printf '\n=== State after the failure\n'
  show kubectl get nodes,pods --all-namespaces --output wide
  show kubectl get events --all-namespaces --sort-by .metadata.creationTimestamp
  # One by one: a kind that isn't installed would hide the others.
  for kind in rules exemptions policyreports validatingwebhookconfigurations; do
    show kubectl get "$kind" --all-namespaces --output yaml
  done
  show kubectl --namespace "$namespace" get deployments,replicasets,services,endpointslices,networkpolicies,leases --output wide
  show kubectl --namespace "$namespace" describe deployments,pods
  if [[ ${scenario:-} == cert-manager ]]; then
    show kubectl --namespace "$namespace" describe issuers,certificates,certificaterequests
    show kubectl --namespace cert-manager logs --selector app.kubernetes.io/instance=cert-manager --tail 50 --prefix
  fi
  printf '\n--- entries of the Secrets, with their size\n'
  timeout 30 kubectl --namespace "$namespace" get secrets --output json |
    jq --compact-output '.items[] | {name: .metadata.name, entries: (.data // {} | map_values(length))}'
  for pod in $(timeout 30 kubectl --namespace "$namespace" get pods --output name); do
    show kubectl --namespace "$namespace" logs "$pod" --tail 300
    show kubectl --namespace "$namespace" logs "$pod" --tail 100 --previous
  done
  show kubectl --namespace judges logs deployment/fake-judges --tail 50
  printf '\n--- what the API server says about webhooks\n'
  timeout 30 kubectl --namespace kube-system logs --selector component=kube-apiserver --tail 5000 | grep -i webhook | tail -n 50
}

finish() {
  local code=$?
  trap - ERR
  if ((code != 0)); then
    set +e
    show_everything
    # The reason is far above now.
    printf '\n=== Failed after %ss, in the step: %s\n' "$SECONDS" "$step"
  fi
  rm -rf "$work"
  exit "$code"
}
trap finish EXIT
# Otherwise nothing says which command ended the script.
trap 'echo "::error::line $LINENO failed: $BASH_COMMAND" >&2' ERR

# eventually COMMAND...: tries for two minutes.
eventually() {
  local deadline=$((SECONDS + 120))
  until "$@" >"$work/last" 2>&1; do
    if ((SECONDS > deadline)); then
      cat "$work/last"
      fail "Never happened: $*"
    fi
    sleep 2
  done
}

create() { kubectl --namespace team create configmap "$1" --from-literal=text="$2" --dry-run=server; }
is_admitted() { create "$@"; }
is_denied() {
  local output
  if output=$(create "$@" 2>&1); then
    echo "admitted: $output"
    return 1
  fi
  echo "$output"
  [[ $output == *'Rule "enforced"'* && $output == *"$explanation"* ]]
}
is_blocked() {
  local output
  if output=$(create "$@" 2>&1); then
    echo "admitted: $output"
    return 1
  fi
  echo "$output"
  [[ $output == *"failed calling webhook"* ]]
}
# says TEXT COMMAND...: the command succeeds and prints the text, such as a warning.
says() {
  local text=$1 output
  shift
  output=$("$@" 2>&1) || {
    echo "$output"
    return 1
  }
  echo "$output"
  [[ $output == *"$text"* ]]
}
# The LLM refuses to review it, so it can't be judged.
is_rejected_unjudged() {
  local output
  if output=$(create "$1" unreviewable 2>&1); then
    echo "admitted: $output"
    return 1
  fi
  echo "$output"
  [[ $output == *'Rule "enforced"'* && $output == *"without being judged"* ]]
}
create_account() { kubectl --namespace team create serviceaccount "$1" --dry-run=server; }
equals() { # WANT COMMAND...
  local want=$1 got
  shift
  got=$("$@") || return 1
  echo "got '$got', want '$want'"
  [[ $got == "$want" ]]
}
has_report() {
  kubectl --namespace team get policyreports --output json | jq --exit-status --arg explanation "$explanation" '
    any(.items[].results[]?; .policy == "audited" and .result == "fail" and
      any(.resources[]; .name == "existing") and (.message | contains($explanation)))'
}
blocks() { kubectl get validatingwebhookconfiguration dot-policy-webhook --output json | jq --exit-status 'any(.webhooks[]?; .failurePolicy == "Fail")'; }

prepare() {
  log "Creating the cluster"
  kind create cluster --name "$cluster" --wait 3m
  [[ $(kubectl config current-context) == "kind-$cluster" ]] || fail "This isn't the cluster of this test."
  kind load docker-image --name "$cluster" dot-policy:ci fake-judges:ci
  kubectl apply --filename test/chart/fake-judges.yaml
  kubectl --namespace judges rollout status deployment fake-judges --timeout 2m
  kubectl create namespace "$namespace"
  kubectl --namespace "$namespace" create secret generic dot-policy-judges \
    --from-literal=TYPESAFE_API_KEY=not-a-real-key --from-literal=OPENAI_API_KEY=not-a-real-key
  kubectl create namespace team
  # Before there are any rules.
  kubectl --namespace team create configmap existing --from-literal=text=violating
}

helm_do() { # install|upgrade ARGUMENTS...
  local action=$1
  shift
  log "helm $action $*"
  helm "$action" dot-policy "$@" --namespace "$namespace" --wait --timeout 5m
}

check_everything() {
  log "Checking admission"
  eventually is_denied bad violating
  is_admitted good fine
  is_admitted overturned looks-bad
  eventually is_admitted exempted violating
  eventually equals True kubectl get rule enforced --output 'jsonpath={.status.conditions[?(@.type=="Enforced")].status}'
  log "Checking what can't be judged"
  is_rejected_unjudged unjudged
  eventually says 'without being judged by rule "admitting"' create_account unreviewable
  log "Checking warnings from a rule in Audit mode"
  # Exempted only from the rule that is enforced.
  eventually says "violates rule \"audited\" (not enforced). A model explains: $explanation" create exempted violating
  log "Checking audit"
  eventually equals 1 kubectl get rule audited --output 'jsonpath={.status.violations}'
  eventually has_report
}

rules() { kubectl get rules --output json | jq --sort-keys '[.items[] | {name: .metadata.name, uid: .metadata.uid, spec}]'; }
secret() { kubectl --namespace "$namespace" get secret dot-policy-webhook-certificate --output json; }

# remember and check_kept compare what upgrades must not change.
remember() {
  secret >"$work/secret"
  rules >"$work/rules"
}
check_kept() {
  log "Checking what the upgrade kept"
  jq --exit-status '.data | .["tls.crt"] and .["tls.key"] and .["audit-key"] and .["audit-judgments"]' "$work/secret" >/dev/null ||
    fail "The manager didn't fill the Secret before the upgrade."
  secret >"$work/secret-now"
  jq --null-input --exit-status --slurpfile old "$work/secret" --slurpfile new "$work/secret-now" '
    def fixed: .data | {crt: .["tls.crt"], key: .["tls.key"], audit: .["audit-key"]};
    def count: .data["audit-judgments"] | @base64d | fromjson;
    ($old[0] | fixed) == ($new[0] | fixed) and
    ($old[0] | count.since) == ($new[0] | count.since) and
    ($old[0] | count.judgments) <= ($new[0] | count.judgments)' >/dev/null ||
    fail "The upgrade changed the certificate, audit's key or its count."
  rules | diff "$work/rules" - || fail "The upgrade changed the rules."
}

uninstall() {
  log "Uninstalling while dot-policy is down"
  eventually blocks
  kubectl --namespace "$namespace" scale deployment dot-policy-controller-manager --replicas 0
  # What nobody can judge is rejected, because the rule says Block.
  eventually is_blocked good fine
  helm uninstall dot-policy --namespace "$namespace" --wait --timeout 3m
  [[ -z $(kubectl get validatingwebhookconfiguration dot-policy-webhook --ignore-not-found) ]] ||
    fail "The webhook configuration is still there."
  eventually is_admitted bad violating
  rules | diff "$work/rules" - || fail "Uninstalling changed the rules."
}

scenario=${1:-}
case $scenario in
  pull-request)
    prepare
    helm_do install "${pull_request[@]}"
    kubectl apply --filename test/chart/rules.yaml
    check_everything
    remember
    helm_do upgrade "${pull_request[@]}" --set replicas=1,audit.rate=4,admission.perUser.rate=3
    check_kept
    check_everything
    uninstall
    ;;
  published)
    for attempt in 1 2 3 4 5; do
      if helm show chart "$published_chart" >"$work/published" 2>"$work/error"; then break; fi
      cat "$work/error"
      if ((attempt == 5)); then
        # Without a login, the registry doesn't say whether a chart is private or missing.
        if [[ -e hack/nothing-released-yet ]] && grep -qE 'status code 40[134]' "$work/error"; then
          echo "::warning::Upgrades weren't tested: there is no published chart yet, or it isn't public."
          exit 0
        fi
        fail "The published chart can't be read. If this is about a new package, it has to be made public."
      fi
      sleep $((attempt * 10))
    done
    version=$(yq .version "$work/published")
    revision=$(yq '.annotations["org.opencontainers.image.revision"]' "$work/published")
    [[ $revision =~ ^[0-9a-f]{40}$ ]] || fail "The published chart doesn't say which commit it is from."
    # Its values can have other names than those of this commit.
    git show "$revision:test/chart/values.yaml" >"$work/values.yaml"
    prepare
    helm_do install "$published_chart" --version "$version" --values "$work/values.yaml"
    kubectl apply --filename test/chart/rules.yaml
    eventually is_denied bad violating
    eventually has_report
    remember
    helm_do upgrade "${pull_request[@]}" --reset-values
    check_kept
    check_everything
    uninstall
    ;;
  cert-manager)
    prepare
    log "Installing cert-manager $cert_manager_version"
    kubectl apply --filename "https://github.com/cert-manager/cert-manager/releases/download/$cert_manager_version/cert-manager.yaml"
    kubectl apply --server-side --filename "https://raw.githubusercontent.com/prometheus-operator/prometheus-operator/$prometheus_operator_version/example/prometheus-operator-crd/monitoring.coreos.com_servicemonitors.yaml"
    kubectl --namespace cert-manager wait deployment --all --for condition=Available --timeout 3m
    # Its webhook needs a moment more.
    echo '{"apiVersion": "cert-manager.io/v1", "kind": "Issuer", "metadata": {"name": "test"}, "spec": {"selfSigned": {}}}' >"$work/issuer.json"
    eventually kubectl --namespace team create --dry-run=server --filename "$work/issuer.json"
    helm_do install "${pull_request[@]}" --set certManager.enabled=true,serviceMonitor.enabled=true,networkPolicy.enabled=true
    kubectl apply --filename test/chart/rules.yaml
    check_everything
    log "Checking that the manager and cert-manager agree"
    ca=$(kubectl --namespace "$namespace" get secret dot-policy-webhook-cert-manager --output 'jsonpath={.data.ca\.crt}')
    bundles() { kubectl get validatingwebhookconfiguration dot-policy-webhook --output json | jq --raw-output '[.webhooks[].clientConfig.caBundle] | unique | join(" ")'; }
    generation() { kubectl get validatingwebhookconfiguration dot-policy-webhook --output 'jsonpath={.metadata.generation}'; }
    eventually equals "$ca" bundles
    before=$(generation)
    sleep 75 # the manager checks every minute
    [[ $(generation) == "$before" && $(bundles) == "$ca" ]] || fail "The webhook configuration keeps changing."
    remember
    uninstall
    ;;
  *) fail "usage: install.sh pull-request | published | cert-manager" ;;
esac
log "Everything works"
