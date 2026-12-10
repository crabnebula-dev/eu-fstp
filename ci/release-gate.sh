#!/usr/bin/env bash
set -euo pipefail

if [[ $GITHUB_EVENT_NAME != push || $GITHUB_REF_TYPE != tag ]]; then
  commit=$(git rev-parse --short=12 HEAD)
  echo "version=v0.0.0-dry.$commit" >> "$GITHUB_OUTPUT"
  echo 'publish=false' >> "$GITHUB_OUTPUT"
  exit 0
fi

version=$GITHUB_REF_NAME
if [[ ! $version =~ ^v[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$ || ${#version} -gt 64 ]]; then
  echo "Invalid release tag: $version" >&2
  exit 1
fi
git merge-base --is-ancestor "$GITHUB_SHA" origin/main || {
  echo "Tag a commit on the integration branch." >&2
  exit 1
}

url="$GITHUB_API_URL/repos/$GITHUB_REPOSITORY/actions/workflows/ci.yml/runs"
query="head_sha=$GITHUB_SHA&event=workflow_dispatch&status=success&per_page=100"
for ((page=1; page<=10; page++)); do
  runs=$(curl -fsSL --proto '=https' -H "Authorization: Bearer $GH_TOKEN" \
    -H 'Accept: application/vnd.github+json' -H 'X-GitHub-Api-Version: 2022-11-28' \
    "$url?$query&page=$page")
  if jq -e --arg sha "$GITHUB_SHA" 'any(.workflow_runs[];
      .head_sha == $sha and .event == "workflow_dispatch" and
      .conclusion == "success" and .display_title == "ci full")' <<< "$runs" >/dev/null; then
    echo "version=$version" >> "$GITHUB_OUTPUT"
    echo 'publish=true' >> "$GITHUB_OUTPUT"
    exit 0
  fi
  if ! jq -e '.workflow_runs | length == 100' <<< "$runs" >/dev/null; then
    break
  fi
done
echo "Run full CI for $GITHUB_SHA before publishing this tag." >&2
exit 1
