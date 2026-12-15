#!/usr/bin/env bash
# ADR-003 requires full CI for the tagged commit.
set -euo pipefail
export GITHUB_OUTPUT
GITHUB_OUTPUT=$(mktemp)
trap 'rm -f "$GITHUB_OUTPUT"' EXIT
export GITHUB_SHA=abc GITHUB_REF_NAME=v1.0.0 GH_TOKEN=test
export GITHUB_API_URL=https://example.invalid GITHUB_REPOSITORY=example/test
export RUNS_URL="https://example.invalid/repos/example/test/actions/workflows/ci.yml/runs?head_sha=abc&event=workflow_dispatch&status=success&per_page=100&page="

# Only the exact calls the gate should make succeed.
git() {
  case "$*" in
    'rev-parse --short=12 HEAD') echo 123456789abc ;;
    'merge-base --is-ancestor abc origin/main') [[ ${ANCESTOR:-yes} == yes ]] ;;
    *) echo "unexpected git $*" >&2; return 2 ;;
  esac
}
# One run per page, or with PAGED=yes a full page of light runs first.
# Pages past the data are empty. TRANSPORT=fail fails every request.
curl() {
  local url=${*: -1}
  if [[ $url != "$RUNS_URL"* ]]; then
    echo "unexpected URL $url" >&2
    return 22
  fi
  [[ ${TRANSPORT:-ok} == ok ]] || return 7
  local page=${url#"$RUNS_URL"} last=1
  [[ ${PAGED:-no} == no ]] || last=2
  if [[ ${PAGED:-no} == yes && $page == 1 ]]; then
    jq -n --arg sha "$RUN_SHA" '{workflow_runs: [range(100) |
      {head_sha: $sha, event: "workflow_dispatch", display_title: "ci light", conclusion: "success"}]}'
  elif [[ $page == "$last" ]]; then
    jq -n --arg sha "$RUN_SHA" --arg event "$RUN_EVENT" --arg title "$TITLE" \
      --arg conclusion "$CONCLUSION" '{workflow_runs: [{head_sha: $sha, event: $event, display_title: $title, conclusion: $conclusion}]}'
  else
    echo '{"workflow_runs": []}'
  fi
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
published() {
  gate
  test "$(cat "$GITHUB_OUTPUT")" = $'version=v1.0.0\npublish=true'
}

export GITHUB_EVENT_NAME=workflow_dispatch
for GITHUB_REF_TYPE in branch tag; do
  export GITHUB_REF_TYPE
  gate
  test "$(cat "$GITHUB_OUTPUT")" = $'version=v0.0.0-dry.123456789abc\npublish=false'
done

export GITHUB_EVENT_NAME=push GITHUB_REF_TYPE=tag
export RUN_SHA=abc RUN_EVENT=workflow_dispatch TITLE='ci full' CONCLUSION=success
published
PAGED=yes published
GITHUB_REF_NAME=invalid refused
ANCESTOR=no refused
TRANSPORT=fail refused
RUN_EVENT=push refused
TITLE='ci light' refused
RUN_SHA=def refused
CONCLUSION=failure refused
