#!/usr/bin/env bash
# Stands for docker, kind, kubectl, helm, make, go and the client. It writes down how it was
# called and remembers in $STATE which cluster and images exist.
set -euo pipefail
name=$(basename "$0")
echo "$name $*" >>"$STATE/calls"
# Whoever is called must not get the keys.
if [[ -n ${TYPESAFE_API_KEY:-}${OPENAI_API_KEY:-} ]]; then echo "$name" >>"$STATE/got-keys"; fi
if [[ $name == helm && -n ${!HELM_KUBE@} ]]; then touch "$STATE/other-server"; fi
if [[ -n ${FAIL_ON:-} && "$name $*" =~ $FAIL_ON ]]; then echo "failed on purpose" >&2; exit 1; fi
if [[ -n ${WAIT_ON:-} && "$name $*" =~ $WAIT_ON ]]; then trap 'exit 130' INT; touch "$STATE/waiting"; sleep "${WAIT:-30}"; fi

after() { # OPTION ARGUMENTS...: the value after the option
  local option=$1
  shift
  while (($#)); do
    if [[ $1 == "$option" ]]; then echo "$2"; return; fi
    shift
  done
}

case "$name $*" in
  "docker info"*) echo "$STATE" ;;
  "docker ps"*) if [[ -e $STATE/cluster && $* == *"=$(cat "$STATE/cluster")" ]]; then echo id; fi ;;
  "docker images"*) if [[ -e $STATE/image-${*: -1} ]]; then echo id; fi ;;
  # Like the real ones, these stop when nobody reads what they write.
  "docker image rm"*) echo Untagged || exit 1; rm "$STATE/image-$3" ;;
  "docker build"*) cat >/dev/null; touch "$STATE/image-$(after --tag "$@")" ;;
  "make docker-build"*) touch "$STATE/image-${2#IMG=}" ;;
  "kind create cluster"*) after --name "$@" >"$STATE/cluster" ;;
  "kind delete cluster"*) echo "Deleting cluster" >&2 || exit 1; if [[ $(after --name "$@") == "$(cat "$STATE/cluster" 2>/dev/null)" ]]; then rm "$STATE/cluster"; fi ;;
  "kind version") echo "kind v0.0.0 go linux/amd64" ;;
  "go build"*) mkdir -p "$(dirname "$3")" && cp "$0" "$3" ;;
  *"version --output json") echo '{"serverVersion": {"gitVersion": "v1.0.0"}}' ;;
  *"get pods --output name") echo pod/manager ;;
  *"create --filename -") cat >"$STATE/secret" ;;
  *"apply --filename -") cat >>"$STATE/applied" ;;
  "client groups"*) echo example.com ;;
  "client summary"*)
    out=$(after -out "$@")
    echo "${RESULT:-fine}" >"$out/summary.json"
    if [[ -n ${UNREADABLE:-} ]]; then touch "$out/six-1.jsonl"; chmod 000 "$out/six-1.jsonl"; fi
    ;;
esac
