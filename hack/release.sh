#!/usr/bin/env bash
# Decides what CI publishes from main, and as which version. The registry is the record
# of what was published: the chart is pushed last, and its annotation
# org.opencontainers.image.revision names the commit. So no tags are needed in Git, and
# the job needs no permission to write to the repository.
#
#   release.sh plan      prints "publish" and "version" for $GITHUB_OUTPUT, "image_digest"
#                        if an earlier run left the image, and "chart_digest" if it even
#                        left the chart
#   release.sh package VERSION IMAGE_DIGEST FOLDER
#                        writes the chart for that image to the folder
#
# REGISTRY_USER and REGISTRY_PASSWORD are optional. HEAD is what gets published, and the
# whole history has to be there.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

# Tests set these.
registry=${RELEASE_REGISTRY:-https://ghcr.io}
image=${RELEASE_IMAGE:-vfarcic/dot-policy}
chart=${RELEASE_CHART:-vfarcic/charts/dot-policy}
folder=charts/dot-policy
revision_annotation=org.opencontainers.image.revision

# What is in the image, according to .dockerignore, and in the chart. Documentation and
# tests aren't.
mapfile -t paths < <(sed -n 's/^!//p' .dockerignore)
paths+=(Dockerfile .dockerignore "$folder"
  ':(exclude)*.md' ':(exclude)*_test.go' ':(exclude)*/testdata/*' ":(exclude)$folder/ci"
  ':(exclude)cmd/evaluate' ':(exclude)cmd/rule-test')

fail() { echo "release.sh: $*" >&2; exit 1; }

request() { curl --silent --show-error --retry 3 --max-time 30 --output "$work/body" --write-out '%{http_code}' "$@"; }

# fetch REPOSITORY PATH: writes the answer of the registry to $work/body. Returns 1 if it
# says that this doesn't exist. ghcr.io also says 403 for that.
fetch() {
  local repository=$1 path=$2 status token
  local -a login=()
  if [[ -n ${REGISTRY_PASSWORD:-} ]]; then
    # Not as an argument, where other processes could see it.
    printf 'user = "%s:%s"\n' "${REGISTRY_USER:-}" "$REGISTRY_PASSWORD" >"$work/login"
    login=(--config "$work/login")
  fi
  status=$(request ${login[@]+"${login[@]}"} "$registry/token?service=ghcr.io&scope=repository:$repository:pull") ||
    fail "the registry doesn't answer"
  if [[ $status == 200 ]]; then
    token=$(jq -er .token "$work/body") || fail "the registry gave no token"
    printf 'header = "Authorization: Bearer %s"\n' "$token" >"$work/token"
    status=$(request --config "$work/token" --dump-header "$work/headers" \
      --header 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json' \
      "$registry/v2/$repository/$path") || fail "the registry doesn't answer"
  fi
  case $status in
    200) ;;
    401 | 403 | 404) return 1 ;;
    *) fail "the registry answered with HTTP $status" ;;
  esac
}

# versions REPOSITORY: the published versions, the highest last.
versions() {
  local last="" page
  while fetch "$1" "tags/list?n=1000${last:+&last=$last}"; do
    page=$(jq -r '.tags // [] | .[]' "$work/body") || fail "the registry gave no list of tags"
    printf '%s\n' "$page"
    # The registry may put fewer in a page. It then says that there is another one.
    grep -qi '^link:' "$work/headers" || break
    [[ -n $page && $last != "$(tail -n 1 <<<"$page")" ]] || fail "the registry repeats a page of tags"
    last=$(tail -n 1 <<<"$page")
  done | { grep -E '^[0-9]+\.[0-9]+\.[0-9]+$' || true; } | sort --version-sort --unique
}

# revision REPOSITORY VERSION: the commit it was built from.
revision() {
  fetch "$1" "manifests/$2" || return 1
  jq -r --arg name "$revision_annotation" '.annotations[$name] // ""' "$work/body"
}

# digest: the one of what was fetched last.
digest() {
  local digest
  digest=$(tr -d '\r' <"$work/headers" | sed -nE 's/^docker-content-digest: *(sha256:[0-9a-f]{64})$/\1/Ip' | tail -n 1)
  [[ -n $digest ]] || fail "the registry gave no digest"
  echo "$digest"
}

highest() { printf '%s\n' "$@" | sort --version-sort | tail -n 1; }

# bump VERSION SINCE: the next version, going by the commits that changed something
# that is published. Until 1.0.0, breaking changes raise the minor version too: 1.0.0 is
# a decision, made by changing the version in Chart.yaml.
bump() {
  local major minor patch messages
  IFS=. read -r major minor patch <<<"$1"
  messages=$(git log --full-history --no-merges --format=%B "$2..HEAD" -- "${paths[@]}")
  # Here-strings, because grep -q would end a pipe early.
  if grep -qE '^([a-z]+(\([^)]*\))?!: |BREAKING[ -]CHANGE: )' <<<"$messages"; then
    if ((major > 0)); then echo "$((major + 1)).0.0"; else echo "0.$((minor + 1)).0"; fi
  elif grep -qE '^feat(\([^)]*\))?: ' <<<"$messages"; then
    echo "$major.$((minor + 1)).0"
  else
    echo "$major.$minor.$((patch + 1))"
  fi
}

plan() {
  local head floor latest since version found="" published images
  head=$(git rev-parse HEAD)
  floor=$(sed -nE 's/^version: ([0-9]+\.[0-9]+\.[0-9]+)$/\1/p' "$folder/Chart.yaml")
  [[ -n $floor ]] || fail "$folder/Chart.yaml has no version such as 1.2.3"
  published=$(versions "$chart")
  if [[ -z $published ]]; then
    # Starting again at the first version because of one wrong answer would be bad.
    sleep "${CONFIRM_AFTER:-10}"
    published=$(versions "$chart")
  fi
  latest=$(tail -n 1 <<<"$published")
  if [[ -z $latest ]]; then
    version=$floor
  else
    since=$(revision "$chart" "$latest") || fail "the chart $latest can't be read"
    git cat-file -e "$since^{commit}" 2>/dev/null ||
      fail "the chart $latest was made from the commit '$since', which isn't in the history"
    if git merge-base --is-ancestor HEAD "$since"; then
      echo "This commit, or a later one, was published as $latest." >&2
      echo "publish=false"
      if [[ $since == "$head" ]]; then
        found=$(digest)
        echo "version=$latest"
        echo "chart_digest=$found"
        revision "$image" "$latest" >/dev/null || fail "the image $latest can't be read"
        found=$(digest)
        echo "image_digest=$found"
      fi
      return
    fi
    if git diff --quiet "$since" HEAD -- "${paths[@]}"; then
      echo "Nothing in the image or the chart changed since $latest." >&2
      echo "publish=false"
      return
    fi
    version=$(highest "$floor" "$(bump "$latest" "$since")")
  fi
  # A run that failed can have left an image without a chart. Another run for the same
  # commit uses it; any other one leaves it alone and takes the next version.
  images=$(versions "$image")
  while grep -qxF "$version" <<<"$images"; do
    found=$(revision "$image" "$version") || fail "the image $version can't be read"
    [[ $found != "$head" ]] || break
    version="${version%.*}.$((${version##*.} + 1))"
    found=""
  done
  [[ -z $found ]] || found=$(digest)
  echo "publish=true"
  echo "version=$version"
  echo "image_digest=$found"
}

package() {
  local version=$1 digest=$2 target=$3
  [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "'$version' isn't a version"
  [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]] || fail "'$digest' isn't a digest"
  cp -r "$folder" "$work/dot-policy"
  DIGEST=$digest REVISION=$(git rev-parse HEAD) yq --inplace '
    .annotations["policy.devopstoolkit.ai/image-digest"] = strenv(DIGEST) |
    .annotations["'"$revision_annotation"'"] = strenv(REVISION)' "$work/dot-policy/Chart.yaml"
  helm package "$work/dot-policy" --version "$version" --app-version "$version" --destination "$target"
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
case ${1:-} in
  plan) plan ;;
  package) package "$2" "$3" "$4" ;;
  *) fail "usage: release.sh plan | package VERSION IMAGE_DIGEST FOLDER" ;;
esac
