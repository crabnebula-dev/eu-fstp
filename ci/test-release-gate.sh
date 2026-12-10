#!/usr/bin/env bash
# ADR-003 requires full CI for the tagged commit.
set -euo pipefail
export GITHUB_OUTPUT
GITHUB_OUTPUT=$(mktemp)
trap 'rm -f "$GITHUB_OUTPUT"' EXIT
export GITHUB_SHA=abc GITHUB_REF_NAME=v1.0.0 GH_TOKEN=test
export GITHUB_API_URL=https://example.invalid GITHUB_REPOSITORY=example/test

git() {
  case "$1" in
    rev-parse) echo 123456789abc ;;
    merge-base) [[ ${ANCESTOR:-yes} == yes ]] ;;
    *) return 1 ;;
  esac
}
curl() {
  jq -n --arg sha "$RUN_SHA" --arg event "$RUN_EVENT" --arg title "$TITLE" \
    --arg conclusion "$CONCLUSION" '{workflow_runs: [{head_sha: $sha, event: $event, display_title: $title, conclusion: $conclusion}]}'
}
export -f git curl
gate() {
  : > "$GITHUB_OUTPUT"
  bash ci/release-gate.sh
}
refused() {
  if gate; then exit 1; fi
  test ! -s "$GITHUB_OUTPUT"
}

export GITHUB_EVENT_NAME=workflow_dispatch
for GITHUB_REF_TYPE in branch tag; do
  export GITHUB_REF_TYPE
  gate
  test "$(cat "$GITHUB_OUTPUT")" = $'version=v0.0.0-dry.123456789abc\npublish=false'
done

export GITHUB_EVENT_NAME=push GITHUB_REF_TYPE=tag
export RUN_SHA=abc RUN_EVENT=workflow_dispatch TITLE='ci full' CONCLUSION=success
gate
test "$(cat "$GITHUB_OUTPUT")" = $'version=v1.0.0\npublish=true'
GITHUB_REF_NAME=invalid refused
ANCESTOR=no refused
RUN_EVENT=push refused
TITLE='ci light' refused
RUN_SHA=def refused
CONCLUSION=failure refused
