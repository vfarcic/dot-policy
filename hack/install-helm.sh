#!/usr/bin/env bash
# Installs Helm for the job that publishes. That job may write packages, so it gets
# nothing whose content isn't known in advance, which excludes devbox and its installers.
#
#   install-helm.sh FOLDER
#
# To update it, change both lines. The checksum is in the file of the same name with
# .sha256sum at the end.
set -euo pipefail
version=v4.3.2
checksum=d1c0278d46beab79582d7e50f5b3dc206944ba8e577cde618513fd07daa53983

target=${1:?usage: install-helm.sh FOLDER}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Tests set HELM_DOWNLOADS.
curl --fail --silent --show-error --location --retry 3 --max-time 120 --output "$work/helm.tar.gz" \
  "${HELM_DOWNLOADS:-https://get.helm.sh}/helm-$version-linux-amd64.tar.gz"
echo "$checksum  $work/helm.tar.gz" | sha256sum --check --strict --quiet
mkdir -p "$target"
tar --extract --gzip --file "$work/helm.tar.gz" --directory "$target" --strip-components 1 linux-amd64/helm
