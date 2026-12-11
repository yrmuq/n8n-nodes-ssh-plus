#!/usr/bin/env bash
set -euo pipefail

base=$1
head=$2
if [[ $base == 0000000000000000000000000000000000000000 ]]; then
  base=$(git hash-object -t tree /dev/null)
fi

if git diff --quiet "$base" "$head" -- . \
  ':(exclude).github/**' ':(exclude)README.md' ':(exclude)docs/**' \
  ':(exclude)chit/**' ':(exclude)assets/**' ':(exclude).trivyignore.yaml' \
  ':(exclude)VERSION'; then
  echo 'program=false'
else
  status=$?
  [[ $status == 1 ]] || exit "$status"
  echo 'program=true'
fi
