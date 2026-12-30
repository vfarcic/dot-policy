#!/usr/bin/env bash
# Decides what CI publishes from main, and as which version. The registry is the record
# of what was published: the chart is pushed last, and its annotation
# org.opencontainers.image.revision names the commit. So no tags are needed in Git, and
# the job needs no permission to write to the repository.
#
#   release.sh plan      prints "publish" and "version" for $GITHUB_OUTPUT, "image_digest"
#                        if an earlier run left the image, and "chart_digest" if it even
#                        left the chart
#   release.sh check image|chart VERSION
#                        fails if that version exists. Run it right before each push
#   release.sh package VERSION IMAGE_DIGEST FOLDER
#                        writes the chart for that image to the folder
#
# REGISTRY_USER and REGISTRY_PASSWORD are optional. HEAD is what gets published, and the
# whole history has to be there. FIRST_RELEASE=true confirms that nothing was published
# yet: the registry gives the same answer for that as when it denies access. It only counts
# while main has the file hack/nothing-released-yet, and without it nothing is published
# until that file is deleted.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

# Tests set these.
registry=${RELEASE_REGISTRY:-https://ghcr.io}
image=${RELEASE_IMAGE:-vfarcic/dot-policy}
chart=${RELEASE_CHART:-vfarcic/charts/dot-policy}
folder=charts/dot-policy
pending=hack/nothing-released-yet
revision_annotation=org.opencontainers.image.revision

# What is in the image, according to .dockerignore, and in the chart. Documentation and
# tests aren't.
mapfile -t paths < <(sed -n 's/^!//p' .dockerignore)
paths+=(Dockerfile .dockerignore "$folder"
  ':(exclude)*.md' ':(exclude)*_test.go' ':(exclude)*/testdata/*' ":(exclude)$folder/ci"
  ':(exclude)cmd/evaluate' ':(exclude)cmd/rule-test')

fail() { echo "release.sh: $*" >&2; exit 1; }

# confirm: sets "first" to true if this can be the first release.
confirm() {
  first=false
  [[ -e $pending ]] || return 0
  # A repeated run has an old commit, and actions/checkout sets origin/main to it.
  # Only "main" could also be a tag.
  git fetch --quiet origin refs/heads/main || fail "main can't be read"
  git cat-file -e "FETCH_HEAD:$pending" 2>/dev/null || return 0
  [[ ${FIRST_RELEASE:-} == true ]] ||
    fail "$pending is still there. Confirm the first release or, if it happened, delete that file: see docs/development.md, \"Releases\""
  first=true
}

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

# versions REPOSITORY: the published versions, the highest last. Fails if the registry
# doesn't show them, except for a confirmed first release.
versions() {
  local last="" page
  while true; do
    if ! fetch "$1" "tags/list?n=1000${last:+&last=$last}"; then
      [[ -z $last && $first == true ]] ||
        fail "the registry denies access to $1, or it doesn't exist"
      break
    fi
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
# a decision, made by changing the version in Chart.yaml. Only subjects count, because the
# text of a message can quote the release notes of a dependency.
bump() {
  local major minor patch subjects
  IFS=. read -r major minor patch <<<"$1"
  subjects=$(git log --full-history --no-merges --format=%s "$2..HEAD" -- "${paths[@]}")
  # Here-strings, because grep -q would end a pipe early.
  if grep -qE '^[a-z]+(\([^)]*\))?!: ' <<<"$subjects"; then
    if ((major > 0)); then echo "$((major + 1)).0.0"; else echo "0.$((minor + 1)).0"; fi
  elif grep -qE '^feat(\([^)]*\))?: ' <<<"$subjects"; then
    echo "$major.$((minor + 1)).0"
  else
    echo "$major.$minor.$((patch + 1))"
  fi
}

plan() {
  local head floor latest since version found="" published images old commit
  head=$(git rev-parse HEAD)
  floor=$(sed -nE 's/^version: ([0-9]+\.[0-9]+\.[0-9]+)$/\1/p' "$folder/Chart.yaml")
  [[ -n $floor ]] || fail "$folder/Chart.yaml has no version such as 1.2.3"
  published=$(versions "$chart")
  [[ -n $published || $first == true ]] || fail "the registry has no version of the chart"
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
      # A repeated run may still have to attest what it published, also if a later commit
      # was released since. Versions older than this commit can't be from it.
      while read -r old; do
        commit=$(revision "$chart" "$old") || fail "the chart $old can't be read"
        if [[ $commit == "$head" ]]; then
          found=$(digest)
          echo "version=$old"
          echo "chart_digest=$found"
          revision "$image" "$old" >/dev/null || fail "the image $old can't be read"
          found=$(digest)
          echo "image_digest=$found"
          break
        fi
        ! git merge-base --is-ancestor "$commit" HEAD 2>/dev/null || break
      done < <(sort --version-sort --reverse <<<"$published")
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
  [[ -z $latest || -n $images ]] || fail "the registry has versions of the chart, but none of the image"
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

check() {
  local repository version=$2 existing
  case $1 in
    image) repository=$image ;;
    chart) repository=$chart ;;
    *) fail "'$1' is neither image nor chart" ;;
  esac
  [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "'$version' isn't a version"
  existing=$(versions "$repository")
  if grep -qxF "$version" <<<"$existing" || fetch "$repository" "manifests/$version"; then
    fail "$repository $version exists already, and published versions are never overwritten"
  fi
}

package() {
  local version=$1 digest=$2 target=$3
  [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "'$version' isn't a version"
  [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]] || fail "'$digest' isn't a digest"
  cp -r "$folder" "$work/dot-policy"
  # Without yq, which the publishing job would have to install.
  [[ $(grep -cx 'annotations: {}' "$work/dot-policy/Chart.yaml") == 1 ]] ||
    fail "$folder/Chart.yaml needs the line 'annotations: {}'"
  sed -i "s|^annotations: {}\$|annotations: {policy.devopstoolkit.ai/image-digest: \"$digest\", $revision_annotation: \"$(git rev-parse HEAD)\"}|" \
    "$work/dot-policy/Chart.yaml"
  helm package "$work/dot-policy" --version "$version" --app-version "$version" --destination "$target"
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
case ${1:-} in
  plan) confirm; plan ;;
  check) confirm; check "$2" "$3" ;;
  package) package "$2" "$3" "$4" ;;
  *) fail "usage: release.sh plan | check image|chart VERSION | package VERSION IMAGE_DIGEST FOLDER" ;;
esac
