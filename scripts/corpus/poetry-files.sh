#!/bin/sh
# Downloads pyproject.toml files that use [tool.poetry.dependencies] (GitHub code search, first 200 results) into
# DIR/files, for `dependency-range-audit --json DIR/files`. Needs the GitHub CLI, logged in.
set -eu
dir=$1
mkdir -p "$dir/files"
for page in 1 2; do
  gh api -X GET search/code -f q='"[tool.poetry.dependencies]" filename:pyproject.toml' -f per_page=100 -f page=$page \
    --jq '.items[] | select(.path|endswith("pyproject.toml")) | "\(.repository.full_name) \(.path)"'
done | sort -u | while read -r repo path; do
  d="$dir/files/$(echo "$repo" | tr / _)__$(echo "$path" | tr / _)"
  mkdir -p "$d"
  gh api "repos/$repo/contents/$path" --jq .content | base64 -d > "$d/pyproject.toml" || rm -rf "$d"
done
