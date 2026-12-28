#!/usr/bin/env bash
# Evaluates dot-policy in a KinD cluster that it creates and deletes: what admission and
# audit do with the labeled manifests in research/2026-12-cluster. See docs/development.md,
# "Evaluation in a cluster".
#
#   evaluate-cluster.sh                 with fake judges: free, and only a test of all this
#   evaluate-cluster.sh --real-judges   makes paid calls. TYPESAFE_API_KEY and
#                                       OPENAI_API_KEY have to be set
#   --scenarios LIST   for example scoped:3,audit. The number says how often. By default
#                      each once: six, wide, scoped, without-llm-50, without-llm-70, warn, audit
#   --only LIST        IDs of manifests, separated by commas
#   --max-calls N      calls to the judges after which everything stops: 100 with real ones
#   --max-cost USD     the same for the estimated cost: 0.10 with real ones
#   --out FOLDER       for the results: a new or empty one. The default is a new one in bin/
#   --keep             keeps the cluster and says how to use and delete it
#
# It only touches the cluster, images and files with the name of its own run, and never reads
# or changes your kubeconfig.
set -Eeuo pipefail
cd "$(dirname "$0")/.."

fail() { echo "evaluate-cluster.sh: $*" >&2; exit 1; }
log() { step=$*; printf '\n=== %s\n' "$*"; }

real=false keep=false only="" out="" max_calls="" max_cost=""
scenarios=six,wide,scoped,without-llm-50,without-llm-70,warn,audit
while (($#)); do
  case $1 in
    --real-judges) real=true ;;
    --keep) keep=true ;;
    --scenarios | --only | --max-calls | --max-cost | --out)
      (($# > 1)) || fail "$1 needs a value"
      case $1 in
        --scenarios) scenarios=$2 ;;
        --only) only=$2 ;;
        --max-calls) max_calls=$2 ;;
        --max-cost) max_cost=$2 ;;
        --out) out=$2 ;;
      esac
      shift
      ;;
    *) sed -n '2,/^set /{/^set /!s/^# \{0,1\}//p}' "$0" >&2; exit 2 ;;
  esac
  shift
done
if [[ $real == true ]]; then
  : "${max_calls:=100}" "${max_cost:=0.10}"
else
  : "${max_calls:=100000}" "${max_cost:=1000}"
fi
[[ $max_calls =~ ^[1-9][0-9]*$ ]] || fail "--max-calls has to be a whole number above 0"
[[ $max_cost =~ ^[0-9]+(\.[0-9]+)?$ ]] || fail "--max-cost has to be a number such as 0.50"

if [[ -e $out || -L $out ]]; then
  [[ -d $out ]] || fail "$out isn't a folder"
  content=$(ls -A -- "$out") || fail "$out can't be read"
  [[ -z $content ]] || fail "$out isn't empty: choose a new folder for the results"
fi

# From here on no other program gets the keys, except for the one that writes the Secret.
jev_key=not-a-real-key llm_key=not-a-real-key
if [[ $real == true ]]; then
  jev_key=${TYPESAFE_API_KEY:-} llm_key=${OPENAI_API_KEY:-}
  [[ -n $jev_key && -n $llm_key ]] ||
    fail "TYPESAFE_API_KEY and OPENAI_API_KEY have to be set, for example with USE_VALS=true devbox run"
fi
unset TYPESAFE_API_KEY OPENAI_API_KEY
# These would count more than the kubeconfig that Helm is told to use.
unset "${!HELM_KUBE@}"

for tool in docker kind kubectl helm jq go; do
  command -v "$tool" >/dev/null || fail "$tool is missing: use devbox run"
done
memory=$(awk '$1 == "MemAvailable:" {print int($2 / 1024)}' /proc/meminfo)
((memory >= 4096)) || fail "only $memory MiB of memory are free, and the cluster needs 4096"
for folder in . "$(docker info --format '{{.DockerRootDir}}')"; do
  # The folder of Docker may be on another machine, or hidden.
  disk=$(df --output=avail --block-size=1M "$folder" 2>/dev/null | tail -n 1) || continue
  ((disk >= 10240)) || fail "only $disk MiB are free in $folder, and the images need 10240"
done

run=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
cluster=dot-policy-eval-$run
namespace=dot-policy-system
[[ -z $(docker ps --all --quiet --filter "label=io.x-k8s.kind.cluster=$cluster") ]] || fail "the cluster $cluster exists"
images=("dot-policy:$cluster" "judge-meter:$cluster" "fake-judges:$cluster")
for image in "${images[@]}"; do
  [[ -z $(docker images --quiet "$image") ]] || fail "the image $image exists"
done

: "${out:=bin/$cluster-results}"
mkdir -p -- bin "$out"
out=$(cd -- "$out" && pwd)
work=$(mktemp -d "$PWD/bin/$cluster.XXXXXX")
kubeconfig=$work/kubeconfig
# Every call names the file. The variables are for what doesn't know the option.
export KUBECONFIG=$kubeconfig KUBECACHEDIR=$work/kube TMPDIR=$work
export HELM_CACHE_HOME=$work/helm/cache HELM_CONFIG_HOME=$work/helm/config HELM_DATA_HOME=$work/helm/data
kubectl=(kubectl --kubeconfig "$kubeconfig")
# shellcheck source=test/chart/debug.sh
source test/chart/debug.sh

step=starting created=false
# The user's terminal or pipe may be gone. A tool that can't write to it could stop before it
# has done its work, so it writes to this script.
captured() {
  local text code=0
  text=$("$@" 2>&1) || code=$?
  [[ -z $text ]] || printf '%s\n' "$text"
  return "$code"
}

delete_cluster() {
  local try
  # If "kind create" was interrupted, Docker may still be starting the container.
  for try in 1 2 3 4 5; do
    captured kind delete cluster --name "$cluster" --kubeconfig "$kubeconfig" || true
    sleep 2
    [[ -n $(docker ps --all --quiet --filter "label=io.x-k8s.kind.cluster=$cluster") ]] || return 0
  done
  echo "The cluster $cluster is still there after $try tries. Delete it: kind delete cluster --name $cluster" >&2
  return 1
}

# What this script and the client write to $out
results() { find "$out" -maxdepth 1 -type f \( -name '*.jsonl' -o -name summary.json -o -name environment.json -o -name failure.log \) "$@"; }

finish() {
  local code=$?
  trap '' INT TERM HUP PIPE # a second Ctrl+C must not stop this, so it comes first
  trap - ERR EXIT
  set +e
  if ((code != 0)) && [[ $created == true && $interrupted == false ]]; then
    show_everything "$namespace" >"$out/failure.log" 2>&1
    echo "The state of the cluster is in $out/failure.log"
  fi
  # Also what a failed run leaves. This finds only whole keys, exactly as they are, and only
  # in the files of results(): no parts or encodings, and nothing in a log of the output.
  if [[ $real == true ]]; then
    local scan reason="An API key was in the results"
    results -exec cat {} + | grep -F -f <(printf '%s\n%s\n' "$jev_key" "$llm_key") >/dev/null
    scan="${PIPESTATUS[*]}"
    # Only if everything was read and grep found nothing, there is no key.
    if [[ $scan != "0 1" ]]; then
      [[ $scan == *" 0" ]] || reason="The results couldn't be searched for API keys"
      results -delete
      rmdir -- "$out" 2>/dev/null # unless somebody else put something there
      echo "$reason, so those in $out were deleted." >&2
      code=1
    fi
  fi
  if [[ $keep == true && $created == true ]]; then
    cat <<EOF

The cluster is still there$([[ $real == true ]] && echo ", with your API keys in it, and audit may make more paid calls up to the limit"). Use it:
  kubectl --kubeconfig $kubeconfig get pods --all-namespaces
Delete it:
  kind delete cluster --name $cluster --kubeconfig $kubeconfig
  docker image rm ${images[*]}
  rm -rf $work
EOF
  else
    printf '\n=== Cleaning up\n'
    delete_cluster || code=1
    for image in "${images[@]}"; do
      if [[ -n $(docker images --quiet "$image") ]]; then captured docker image rm "$image"; fi
    done
    rm -rf "$work"
  fi
  ((code == 0)) || printf '\n=== Failed after %ss, in the step: %s\n' "$SECONDS" "$step"
  exit "$code"
}
interrupted=false
trap finish EXIT
trap 'interrupted=true; exit 130' INT
trap 'interrupted=true; exit 143' TERM HUP
# For example in "evaluate-cluster.sh | tee log", where Ctrl+C also ends tee
trap 'interrupted=true; exit 141' PIPE
trap 'echo "line $LINENO failed: $BASH_COMMAND" >&2' ERR

log "Building the evaluation"
export CGO_ENABLED=0
go build -o "$work/client" ./test/evaluation/client
go build -o "$work/image/judge-meter" ./test/evaluation/meter
go build -o "$work/image/fake-judges" ./test/fakejudges
arguments=(-only "$only")
[[ $real == true ]] || arguments+=(-fake)
client() { # COMMAND ARGUMENTS...
  local command=$1
  shift
  "$work/client" "$command" "${arguments[@]}" -kubeconfig "$kubeconfig" -out "$out" "$@"
}

log "What this run needs"
client plan -scenarios "$scenarios" -max-calls "$max_calls"
echo "Limits: $max_calls calls and \$$max_cost. Judges: $([[ $real == true ]] && echo "real, so this costs money" || echo fake)"

log "Building the images"
make docker-build IMG="${images[0]}"
# The base image of dot-policy itself has the certificates for https.
base=$(sed -nE 's/^FROM (gcr\.io[^ ]+)$/\1/p' Dockerfile)
[[ -n $base ]] || fail "the Dockerfile's base image can't be read"
for name in judge-meter fake-judges; do
  printf 'FROM %s\nCOPY %s /judge\nUSER 65532\nENTRYPOINT ["/judge"]\n' "$base" "$name" |
    docker build --quiet --tag "$name:$cluster" --file - "$work/image" >/dev/null
done

log "Creating the cluster $cluster"
created=true
kind create cluster --name "$cluster" --kubeconfig "$kubeconfig" --wait 3m
kind load docker-image --name "$cluster" "${images[@]}"

log "Starting the judges and the meter"
sed "s/fake-judges:ci/fake-judges:$cluster/" test/chart/fake-judges.yaml | "${kubectl[@]}" apply --filename -
if [[ $real == true ]]; then
  "${kubectl[@]}" --namespace judges scale deployment fake-judges --replicas 0
  jev_url=https://api.typesafe.ai/v1 llm_url=https://api.openai.com/v1
else
  "${kubectl[@]}" --namespace judges rollout status deployment fake-judges --timeout 2m
  jev_url=http://fake-judges:8080 llm_url=http://fake-judges:8080
fi
sed -e "s|METER_IMAGE|judge-meter:$cluster|" -e "s|JEV_URL|$jev_url|" -e "s|LLM_URL|$llm_url|" \
  -e "s|MAX_CALLS|$max_calls|" -e "s|MAX_COST|$max_cost|" test/evaluation/meter.yaml | "${kubectl[@]}" apply --filename -
"${kubectl[@]}" --namespace judges wait pod judge-meter --for condition=Ready --timeout 2m

log "Installing dot-policy"
"${kubectl[@]}" create namespace "$namespace"
# From the environment of jq to the API server, so that the keys are in no file or argument
TYPESAFE_API_KEY=$jev_key OPENAI_API_KEY=$llm_key jq --null-input --arg namespace "$namespace" '{
  apiVersion: "v1", kind: "Secret", metadata: {name: "dot-policy-judges", $namespace},
  stringData: ($ENV | {TYPESAFE_API_KEY, OPENAI_API_KEY})}' | "${kubectl[@]}" create --filename -
groups=$(client groups)
install() { # ARGUMENTS...
  helm --kubeconfig "$kubeconfig" upgrade --install dot-policy charts/dot-policy --namespace "$namespace" \
    --values test/evaluation/values.yaml --reset-values --set "image.repository=dot-policy,image.tag=$cluster,image.pullPolicy=Never" \
    --set "audit.customResources[0].apiGroups={$groups}" --wait --timeout 5m "$@" >/dev/null
}
# Without the CRDs of the reports, audit judges nothing, so all calls are for admission.
install

log "Installing the CRDs of the manifests"
"${kubectl[@]}" apply --server-side --filename research/2026-12-admission/crds --filename research/2026-12-cluster/crds >/dev/null
"${kubectl[@]}" wait crd --all --for condition=Established --timeout 2m >/dev/null

log "Sending every manifest without rules"
client preflight

# forget starts the manager again, because it remembers verdicts.
forget() {
  local -a old
  mapfile -t old < <("${kubectl[@]}" --namespace "$namespace" get pods --output name)
  "${kubectl[@]}" --namespace "$namespace" rollout restart deployment dot-policy-controller-manager >/dev/null
  "${kubectl[@]}" --namespace "$namespace" rollout status deployment dot-policy-controller-manager --timeout 3m >/dev/null
  # Until they are gone, they may still get requests.
  "${kubectl[@]}" --namespace "$namespace" wait "${old[@]}" --for delete --timeout 2m >/dev/null
}

IFS=, read -ra list <<<"$scenarios"
for entry in "${list[@]}"; do
  name=${entry%%:*} runs=1
  [[ $entry != *:* ]] || runs=${entry##*:}
  log "Scenario $name"
  case $name in
    # --set would make the threshold a string.
    without-llm-50) install --set judges.withoutLLM=true --set-json judges.threshold=0.5 ;;
    without-llm-70) install --set judges.withoutLLM=true --set-json judges.threshold=0.7 ;;
    audit) install --set policyReports.installCRDs=true ;;
    *) install ;;
  esac
  if [[ $name == audit ]]; then
    forget # it looks for the CRDs when it starts
    client audit -scenarios audit
    continue
  fi
  client rules -scenarios "$name"
  for ((number = 1; number <= runs; number++)); do
    forget
    client admission -scenarios "$name" -repeat "$number"
  done
done

log "Results"
jq --null-input --arg commit "$(git rev-parse HEAD)" --arg changed "$(git status --porcelain -- api cmd internal charts)" \
  --arg kubernetes "$("${kubectl[@]}" version --output json | jq -r .serverVersion.gitVersion)" \
  --arg kind "$(kind version | cut -d ' ' -f 2)" --arg date "$(date -u +%F)" --arg scenarios "$scenarios" --argjson real "$real" \
  '{$date, $commit, uncommittedChanges: ($changed != ""), $kubernetes, $kind, realJudges: $real, $scenarios}' >"$out/environment.json"
client summary
echo "The results are in $out"
