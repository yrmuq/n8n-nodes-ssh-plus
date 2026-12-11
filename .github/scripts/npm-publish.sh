#!/usr/bin/env bash
set -euo pipefail

files=("$RUNNER_TEMP"/packages/*.tgz)
[[ ${#files[@]} == 1 && -f ${files[0]} ]]
archive=${files[0]}
name=$(tar -xOf "$archive" package/package.json | jq -er .name)
[[ $(tar -xOf "$archive" package/package.json | jq -er .version) == "$VERSION" ]]
integrity="sha512-$(openssl dgst -sha512 -binary "$archive" | openssl base64 -A)"
registry=$(mktemp)
status=$(curl --silent --show-error --retry 3 --output "$registry" --write-out '%{http_code}' \
  "https://registry.npmjs.org/${name//\//%2f}/$VERSION")
case "$status" in
  200) [[ $(jq -r .dist.integrity "$registry") == "$integrity" ]] ;;
  404) npm publish "$archive" --access public --provenance --tag latest ;;
  *) echo "Unexpected npm registry response: $status" >&2; exit 1 ;;
esac
for attempt in {1..10}; do
  if [[ $(npm view "$name@latest" version) == "$VERSION" &&
        $(npm view "$name@$VERSION" dist.integrity) == "$integrity" ]]; then
    exit 0
  fi
  sleep "$attempt"
done
exit 1
