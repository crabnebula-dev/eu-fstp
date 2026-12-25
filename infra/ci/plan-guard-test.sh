#!/usr/bin/env bash
# Fixture tests of plan-guard.sh. Each case feeds a `tofu show -json`
# shaped document on stdin, with the exit code of `tofu plan`, and checks
# the guard's exit code. ADR-004 and ADR-028: CI never deletes or
# replaces the hosts that hold custody key material, and it applies no
# change of any kind while applies are off.
set -euo pipefail

guard="$(cd "$(dirname "$0")" && pwd)/plan-guard.sh"
failed=0

# plan <actions as a JSON array> ... prints a plan with one resource
# change per argument.
plan() {
  local i=0 sep=""
  printf '{"format_version":"1.2","planned_values":{},"resource_changes":['
  for actions in "$@"; do
    printf '%s{"address":"hcloud_server.r%d","change":{"actions":%s}}' "$sep" "$i" "$actions"
    sep=","
    i=$((i + 1))
  done
  printf ']}\n'
}

# A plan whose only change is a root output, as tofu 1.13 prints it.
output_only='{"format_version":"1.2","planned_values":{},"resource_changes":null,
  "output_changes":{"dns_records":{"actions":["create"],"before":null,"after":"x"}}}'
# output <actions as JSON> prints a plan with one output change.
output() {
  printf '{"format_version":"1.2","planned_values":{},"output_changes":{"o":{"actions":%s}}}\n' "$1"
}

# A plan that imports one resource and changes nothing else.
import_only='{"format_version":"1.2","planned_values":{},"resource_changes":[
  {"address":"hcloud_server.main","change":{"actions":["no-op"],"importing":{"id":"12"}}}]}'

# expect <name> <exit code> <ALLOW_CHANGES> <tofu plan exit code> <document>
expect() {
  local name="$1" want="$2" allow="$3" plan_rc="$4" doc="$5" got=0
  printf '%s' "$doc" | ALLOW_CHANGES="$allow" "$guard" "$plan_rc" > /dev/null 2>&1 || got=$?
  if [ "$got" = "$want" ]; then
    echo "ok   $name"
  else
    echo "FAIL $name: exit $got, want $want"
    failed=1
  fi
}

expect "no changes pass with applies off" 0 false 0 "$(plan '["no-op"]' '["read"]')"
expect "a plan without resources passes" 0 false 0 "$(plan)"
expect "an update is refused with applies off" 1 false 2 "$(plan '["no-op"]' '["update"]')"
expect "a create is refused with applies off" 1 false 2 "$(plan '["create"]')"
expect "an output change is refused with applies off" 1 false 2 "$output_only"
expect "an import is refused with applies off" 1 false 2 "$import_only"
expect "exit code 2 is refused with applies off even if nothing is listed" 1 false 2 "$(plan '["no-op"]')"
expect "the guard rejects an uppercase environment value" 1 TRUE 2 "$(plan '["update"]')"
expect "an update passes with applies on" 0 true 2 "$(plan '["update"]')"
expect "a create passes with applies on" 0 true 2 "$(plan '["create"]')"
expect "an output change passes with applies on" 0 true 2 "$output_only"
expect "an import passes with applies on" 0 true 2 "$import_only"
expect "listed changes with exit code 0 are refused" 1 true 0 "$(plan '["update"]')"
expect "a delete is refused with applies on" 1 true 2 "$(plan '["delete"]')"
expect "a replace (delete first) is refused with applies on" 1 true 2 "$(plan '["delete","create"]')"
expect "a replace (create first) is refused with applies on" 1 true 2 "$(plan '["create","delete"]')"
expect "a forget is refused with applies on" 1 true 2 "$(plan '["forget"]')"
expect "a delete among updates is refused" 1 true 2 "$(plan '["update"]' '["delete"]')"
expect "an empty action array is refused" 1 true 2 "$(plan '[]')"
expect "an unknown action is refused" 1 true 2 "$(plan '["recreate"]')"
expect "an unknown action sequence is refused" 1 true 2 "$(plan '["update","create"]')"
expect "a missing action array is refused" 1 true 2 "$(plan 'null')"
expect "an output with no actions is refused" 1 true 2 "$(output '[]')"
expect "an unknown output action is refused" 1 true 2 "$(output '["recreate"]')"
expect "a multi-action output sequence is refused" 1 true 2 "$(output '["delete","create"]')"
expect "a non-string output action is refused" 1 true 2 "$(output '1')"
expect "a non-string output action entry is refused" 1 true 2 "$(output '[1]')"
expect "a missing output action array is refused" 1 true 2 "$(output null)"
expect "an output update passes with applies on" 0 true 2 "$(output '["update"]')"
expect "an output deletion passes with applies on" 0 true 2 "$(output '["delete"]')"
expect "an output deletion is refused with applies off" 1 false 2 "$(output '["delete"]')"
expect "an unchanged output passes" 0 true 0 "$(output '["no-op"]')"
expect "a non-string resource action entry is refused" 1 true 2 "$(plan '[1]')"
expect "an empty input is refused" 1 true 0 ""
expect "an empty object is refused" 1 true 0 "{}"
expect "an unrelated JSON object is refused" 1 true 0 '{"name":"example","resource_changes":[]}'
expect "a state document is refused" 1 true 0 '{"format_version":"1.0","values":{}}'
expect "two plan documents are refused" 1 true 0 "$(plan)$(plan)"
expect "an errored plan is refused" 1 true 0 '{"format_version":"1.2","planned_values":{},"errored":true}'
expect "resource_changes of the wrong type is refused" 1 true 0 \
  '{"format_version":"1.2","planned_values":{},"resource_changes":{}}'
expect "input that is not JSON is refused" 1 true 0 "not json"
expect "an unknown plan exit code is a usage error" 2 true 1 "$(plan)"

exit "$failed"
