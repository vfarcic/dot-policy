#!/usr/bin/env bash
# Fails when a version that is kept in several files differs between them, so
# that an update of only some of the files can't be merged.
# Takes the repository root as an optional argument.
set -euo pipefail
cd "${1:-$(dirname "$0")/..}"

failed=0

# same NAME FILE VERSION [FILE VERSION]...: every version must be found and equal.
same() {
  local name=$1 want=$3 ok=1 list=""
  shift
  while (($#)); do
    [[ -n $2 && $2 == "$want" ]] || ok=0
    list+="  $1: ${2:-not found}"$'\n'
    shift 2
  done
  if ((ok)); then
    echo "$name: $want"
  else
    printf '%s versions differ:\n%s' "$name" "$list" >&2
    failed=1
  fi
}

devbox_version() { sed -nE "s/^ *\"$1@([^\"]+)\".*/\1/p" devbox.json; }

# go mod tidy drops the toolchain line when it equals the go line.
go_mod=$(sed -nE 's/^toolchain go(.+)$/\1/p' go.mod)
[[ -n $go_mod ]] || go_mod=$(sed -nE 's/^go (.+)$/\1/p' go.mod)

same "Go" \
  go.mod "$go_mod" \
  Dockerfile "$(sed -nE 's/^ARG BASE_IMAGE=golang:([^@]+).*/\1/p' Dockerfile)" \
  devbox.json "$(devbox_version go)"

same "golangci-lint" \
  Makefile "$(sed -nE 's/^GOLANGCI_LINT_VERSION \?= v(.+)$/\1/p' Makefile)" \
  .custom-gcl.yml "$(sed -nE 's/^version: v(.+)$/\1/p' .custom-gcl.yml)" \
  devbox.json "$(devbox_version golangci-lint)"

# k8s.io/api v0.N belongs to Kubernetes 1.N.
same "Kubernetes minor" \
  "go.mod (k8s.io/api)" "$(sed -nE 's/^[[:space:]]*k8s\.io\/api v0\.([0-9]+)\..*/1.\1/p' go.mod)" \
  "Makefile (envtest)" "$(sed -nE 's/^ENVTEST_K8S_VERSION \?= ([0-9]+\.[0-9]+)\..*/\1/p' Makefile)"

exit "$failed"
