#!/usr/bin/env bash
# Whether a main run may point <image>:main at <commit> (.github/workflows/image.yml, manifest job). Run from a FULL
# checkout (fetch-depth: 0, so every main commit is present):
#   .github/ci/main-moves-forward.sh <image> <commit sha>
# Needs GH_TOKEN (contents: read) and GITHUB_REPOSITORY.
# main's runs do not share a concurrency group (GitHub would cancel a PENDING run when another joins it, and that
# commit would never get its :sha-<short>), so two main runs can overlap and an older commit's run can finish last.
# :main therefore moves only forward: main=true when <commit> is main's head right now, or when it is the commit
# :main holds (the org.opencontainers.image.revision label of its images; the weekly run re-pushes it) or a
# descendant of it. Otherwise main=false, with the reason as a notice: a newer commit's run moved :main already.
# A :main the registry says is "not found", or whose images carry no single full-SHA revision label, or a revision
# this checkout does not have, proves nothing: then only the head check counts (a warning, except for "not found").
# An API or registry error leaves :main where it is: main=false with a warning, and exit 0. On a push the manifest job
# has already written and attested the commit's :sha-<short> when it asks, and a red push run would block that commit's
# release (main-runs-green.sh) over a tag the next main run moves anyway. Only a <commit> that is not a full SHA or not
# in this checkout fails (a broken workflow, not the registry).
# Writes main=true|false to $GITHUB_OUTPUT (stdout without it).
set -euo pipefail

fail() { echo "::error::$*" >&2; exit 1; }

image=${1:?usage: main-moves-forward.sh <image> <commit sha>}
commit=${2:?}
repo=${GITHUB_REPOSITORY:?}
out=${GITHUB_OUTPUT:-/dev/stdout}
full_sha='^[0-9a-f]{40}$'

decide() { echo "main=$1" >> "$out"; }
# an API or registry error: no decision is safe, so :main stays (the run stays green)
leave() {
  echo "::warning::$*: $image:main stays where it is until a later main run moves it" >&2
  decide false
  exit 0
}

printf '%s\n' "$commit" | grep -Eq "$full_sha" || fail "not a full commit SHA: '$commit'"

head=$(gh api "repos/$repo/git/ref/heads/main" --jq .object.sha) || leave "could not read main's head (API error)"
printf '%s\n' "$head" | grep -Eq "$full_sha" || leave "main's head is not a commit SHA: '$head'"
if [ "$head" = "$commit" ]; then
  echo "$commit is main's head: :main moves to it" >&2
  decide true
  exit 0
fi

err=$(mktemp)
trap 'rm -f "$err"' EXIT
if ! images=$(docker buildx imagetools inspect "$image:main" --format '{{json .Image}}' 2> "$err"); then
  msg=$(cat "$err")
  case $msg in
    *": not found"*|*MANIFEST_UNKNOWN*|*"manifest unknown"*)
      echo "::notice::$image:main does not exist and $commit is not main's head ($head): :main is left for main's head" >&2
      decide false
      exit 0 ;;
  esac
  leave "could not read $image:main (registry error, not 'not found'): $msg"
fi

# The revision label all of :main's images agree on; empty when one lacks it, they differ, or the shape is unexpected.
held=$(python3 -c '
import json, sys
try:
    images = json.load(sys.stdin)
    revisions = {image["config"]["Labels"]["org.opencontainers.image.revision"] for image in images.values()}
except (AttributeError, KeyError, TypeError, ValueError):
    revisions = set()
print(revisions.pop() if len(revisions) == 1 else "")
' <<< "$images")

if ! printf '%s\n' "$held" | grep -Eq "$full_sha"; then
  echo "::warning::$image:main's images carry no single full-SHA revision label, and $commit is not main's head" \
    "($head): :main stays until main's head run moves it" >&2
  decide false
  exit 0
fi
git cat-file -e "$commit^{commit}" 2> /dev/null || fail "$commit is not in this checkout (run from a fetch-depth: 0 checkout)"
if ! git cat-file -e "$held^{commit}" 2> /dev/null; then
  echo "::warning::$image:main holds $held, which is not in this checkout's history, and $commit is not main's head" \
    "($head): :main stays until main's head run moves it" >&2
  decide false
  exit 0
fi
if git merge-base --is-ancestor "$held" "$commit"; then
  echo "$commit is or descends from $held, which $image:main holds: :main moves to it" >&2
  decide true
else
  echo "::notice::$image:main holds $held, which $commit does not descend from (a newer commit's run moved it):" \
    ":main stays" >&2
  decide false
fi
