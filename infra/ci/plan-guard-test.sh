#!/usr/bin/env bash
# Fixture tests of plan-guard.sh. Each case feeds a `tofu show -json`
# shaped plan and checks the exit code. ADR-004 and ADR-028: CI never
# deletes or replaces the hosts that hold custody key material, and it
# applies creates or updates only when applies are enabled.
set -euo pipefail

guard="$(cd "$(dirname "$0")" && pwd)/plan-guard.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failed=0

# plan <actions as a JSON array> ... writes one resource change per argument.
plan() {
  local out="$work/plan.json" i=0 sep=""
  {
    printf '{"format_version":"1.2","resource_changes":['
    for actions in "$@"; do
      printf '%s{"address":"hcloud_server.r%d","change":{"actions":%s}}' "$sep" "$i" "$actions"
      sep=","
      i=$((i + 1))
    done
    printf ']}\n'
  } > "$out"
  echo "$out"
}

# expect <name> <exit code> <ALLOW_CHANGES> <plan file>
expect() {
  local name="$1" want="$2" allow="$3" file="$4" got=0
  ALLOW_CHANGES="$allow" "$guard" "$file" > /dev/null 2>&1 || got=$?
  if [ "$got" = "$want" ]; then
    echo "ok   $name"
  else
    echo "FAIL $name: exit $got, want $want"
    failed=1
  fi
}

expect "no changes pass with applies off" 0 false "$(plan '["no-op"]' '["read"]')"
expect "an empty plan passes" 0 false "$(plan)"
expect "an update is refused with applies off" 1 false "$(plan '["no-op"]' '["update"]')"
expect "a create is refused with applies off" 1 false "$(plan '["create"]')"
expect "any value but true keeps applies off" 1 TRUE "$(plan '["update"]')"
expect "an update passes with applies on" 0 true "$(plan '["update"]')"
expect "a create passes with applies on" 0 true "$(plan '["create"]')"
expect "a delete is refused with applies on" 1 true "$(plan '["delete"]')"
expect "a replace (delete first) is refused with applies on" 1 true "$(plan '["delete","create"]')"
expect "a replace (create first) is refused with applies on" 1 true "$(plan '["create","delete"]')"
expect "a forget is refused with applies on" 1 true "$(plan '["forget"]')"
expect "a delete among updates is refused" 1 true "$(plan '["update"]' '["delete"]')"
expect "a missing plan file is a usage error" 2 true "$work/missing.json"

exit "$failed"
