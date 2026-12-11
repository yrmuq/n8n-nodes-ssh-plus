#!/usr/bin/env bash
set -euo pipefail

sha=$1
asset=$2
digest=$(sha256sum "$asset" | cut -d' ' -f1)
version=$(git show "$sha:package.json" | jq -er .version)
repo=$GITHUB_REPOSITORY

current_dev() {
  [[ $(gh api "repos/$repo/git/ref/heads/dev" --jq .object.sha) == "$sha" ]]
}

if ! current_dev; then
  echo 'Dev advanced before draft upload'
  exit 0
fi
if gh api "repos/$repo/git/matching-refs/tags/dev-draft" --jq '.[].ref' | grep -Fxq refs/tags/dev-draft; then
  echo 'The dev draft identifier is already in use as a Git tag' >&2
  exit 1
fi

release=$(gh api --paginate "repos/$repo/releases" --jq '.[] | select(.draft and .tag_name == "dev-draft") | .id')
metadata=$(jq -n --arg sha "$sha" --arg version "$version" '{
  tag_name: "dev-draft", target_commitish: $sha, draft: true, prerelease: false,
  name: ("Dev Draft (v" + $version + ")"),
  body: ("Dev build from commit `" + $sha + "`.")
}')
if [[ -z $release ]]; then
  release=$(gh api -X POST "repos/$repo/releases" --input - --jq .id <<< "$metadata")
fi

current_dev || exit 0
gh release upload dev-draft "$asset" --clobber
[[ $(gh api "repos/$repo/releases/$release/assets" --jq ".[] | select(.name == \"${asset##*/}\") | .digest") == "sha256:$digest" ]]
current_dev || { echo 'Dev advanced during draft upload' >&2; exit 1; }
for id in $(gh api "repos/$repo/releases/$release/assets" --jq ".[] | select(.name != \"${asset##*/}\") | .id"); do
  gh api -X DELETE "repos/$repo/releases/assets/$id"
done
gh api -X PATCH "repos/$repo/releases/$release" --input - --jq '{target_commitish,draft,prerelease}' <<< "$metadata"
