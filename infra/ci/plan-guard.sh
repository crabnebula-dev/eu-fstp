#!/usr/bin/env bash
# Decides whether CI may apply a plan. Reads the output of
# `tofu show -json <plan>` from the file named by $1.
#
# - no-op and read are always allowed. An import alone is a no-op.
# - create and update are allowed only when ALLOW_CHANGES is "true".
# - Any other action, delete and forget included, is refused. The servers
#   hold custody key material (ADR-004, ADR-028), and prevent_destroy
#   misses a resource removed from the code.
#
# Exit 0 allows the plan, exit 1 refuses it, exit 2 is a usage error.
set -euo pipefail

if [ "$#" -ne 1 ] || [ ! -r "$1" ]; then
  echo "usage: plan-guard.sh <plan.json>" >&2
  exit 2
fi
plan="$1"

refused="$(jq -r '.resource_changes[]?
  | select(any(.change.actions[]; . != "no-op" and . != "read" and . != "create" and . != "update"))
  | "\(.change.actions | join("+")) \(.address)"' "$plan")"
if [ -n "$refused" ]; then
  echo "The plan deletes, replaces or forgets these resources. CI never applies that. Do it by hand with a written reason:"
  echo "$refused"
  exit 1
fi

changes="$(jq -r '.resource_changes[]?
  | select(any(.change.actions[]; . == "create" or . == "update"))
  | "\(.change.actions | join("+")) \(.address)"' "$plan")"
if [ -n "$changes" ] && [ "${ALLOW_CHANGES:-false}" != "true" ]; then
  echo "The plan creates or updates these resources, and applies are not enabled."
  echo "Set the repository variable INFRA_ALLOW_CHANGES to true, or run the workflow by hand with allow_changes, to apply it:"
  echo "$changes"
  exit 1
fi
exit 0
