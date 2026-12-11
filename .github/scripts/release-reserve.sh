#!/usr/bin/env bash
set -euo pipefail

git config user.name 'github-actions[bot]'
git config user.email '41898282+github-actions[bot]@users.noreply.github.com'
git fetch origin main --tags
tag="v$VERSION"
record=$(git show origin/main:.github/releases.json | jq -c --arg key "$KEY" '.[$key]')
if [[ $record != null ]]; then
  [[ $(jq -r '.source' <<< "$record") == "$SOURCE" && $(jq -r '.version' <<< "$record") == "$VERSION" ]]
  release_commit=$(git rev-parse "$tag^{commit}")
  [[ $(git rev-parse "$release_commit^") == "$SOURCE" ]]
else
  git switch --detach "$SOURCE"
  npm version "$VERSION" --no-git-tag-version --ignore-scripts
  printf '%s\n' "$VERSION" > VERSION
  git add package.json package-lock.json VERSION
  git commit -m "Release $tag"
  release_commit=$(git rev-parse HEAD)

  git switch --detach origin/main
  npm version "$VERSION" --no-git-tag-version --ignore-scripts
  printf '%s\n' "$VERSION" > VERSION
  jq --arg key "$KEY" --arg version "$VERSION" --arg source "$SOURCE" \
    '.[$key] = {$key, $version, $source}' .github/releases.json > "$RUNNER_TEMP/releases.json"
  mv "$RUNNER_TEMP/releases.json" .github/releases.json
  git add package.json package-lock.json VERSION .github/releases.json
  git commit -m "Record npm release $tag"
  git push --atomic origin HEAD:refs/heads/main "$release_commit:refs/tags/$tag"
fi

echo "commit=$release_commit" >> "$GITHUB_OUTPUT"
if ! gh release view "$tag" >/dev/null 2>&1; then
  gh release create "$tag" --verify-tag --draft --title "$tag" --generate-notes
fi
release_id=$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases" | jq -er --arg tag "$tag" '.[] | select(.tag_name == $tag) | .id')
gh release upload "$tag" "$RUNNER_TEMP"/packages/*.tar.gz "$RUNNER_TEMP/packages/SHA256SUMS" --clobber
for filename in "$RUNNER_TEMP"/packages/*.tar.gz "$RUNNER_TEMP/packages/SHA256SUMS"; do
  digest=$(sha256sum "$filename" | cut -d' ' -f1)
  [[ $(gh api "repos/$GITHUB_REPOSITORY/releases/$release_id/assets" | jq -er --arg name "${filename##*/}" '.[] | select(.name == $name) | .digest') == "sha256:$digest" ]]
done
