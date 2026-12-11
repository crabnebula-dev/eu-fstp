#!/usr/bin/env bash
# Decides whether CI may apply a plan. Reads the JSON rendering on stdin,
# as printed by `tofu show -json <plan>`. $1 is the exit code of
# `tofu plan -detailed-exitcode`: 0 for no changes, 2 for changes.
#
#   tofu show -json plan | plan-guard.sh "$rc"
#
# - Input that is not exactly one OpenTofu plan document is refused.
# - A resource action sequence other than no-op, read, create, update,
#   delete, either replacement order or forget is refused as unsupported.
# - An output action sequence other than no-op, create, update or delete
#   is refused as unsupported.
# - Resource delete, replace and forget are always refused. The servers hold
#   custody key material (ADR-004, ADR-028), and prevent_destroy misses a
#   resource removed from the code.
# - While ALLOW_CHANGES is not "true", any plan with changes is refused:
#   resource creates and updates, imports, output changes and anything
#   else that makes `tofu plan` exit 2.
#
# Exit 0 allows the plan, exit 1 refuses it, exit 2 is a usage error.
set -euo pipefail

if [ "$#" -ne 1 ] || { [ "$1" != 0 ] && [ "$1" != 2 ]; }; then
  echo "usage: tofu show -json <plan> | plan-guard.sh <0|2>" >&2
  exit 2
fi
plan_rc="$1"

# One row per finding: "<kind> <actions> <address>". Kinds: invalid,
# refuse, change. Only addresses and actions leave jq.
# shellcheck disable=SC2016 # $known is a jq variable.
program='
  [["no-op"], ["read"], ["create"], ["update"], ["delete"],
   ["delete", "create"], ["create", "delete"], ["forget"]] as $known
  | [["no-op"], ["create"], ["update"], ["delete"]] as $known_output
  | def acts: if type == "array" then map(tostring) | join("+") else "unreadable" end;
  if length != 1 then "invalid - expected one plan document, got \(length)"
  else .[0]
  | if type != "object"
       or ((.format_version | type) != "string")
       or (.format_version | test("^1\\.[0-9]+$") | not)
       or ((.planned_values | type) != "object")
    then "invalid - not the output of tofu show -json for a saved plan"
    elif .errored == true then "invalid - the plan errored"
    elif ((.resource_changes | type) as $t | $t != "array" and $t != "null")
       or ((.output_changes | type) as $t | $t != "object" and $t != "null")
    then "invalid - resource_changes or output_changes has the wrong type"
    else
      ((.resource_changes // [])[]
        | (.change.actions) as $a
        | (.address // "unknown") as $addr
        | if (any($known[]; . == $a) | not) then "refuse \($a | acts) \($addr)"
          elif $a == ["create"] or $a == ["update"] then "change \($a | acts) \($addr)"
          elif $a == ["no-op"] or $a == ["read"] then
            if .change.importing != null then "change import \($addr)" else empty end
          else "refuse \($a | acts) \($addr)"
          end),
      ((.output_changes // {}) | to_entries[]
        | (.value.actions) as $a
        | if (any($known_output[]; . == $a) | not) then "refuse \($a | acts) output.\(.key)"
          elif $a == ["no-op"] then empty
          else "change \($a | acts) output.\(.key)"
          end)
    end
  end'

if ! rows="$(jq -rs "$program")"; then
  echo "CI refused a plan it could not read as JSON."
  exit 1
fi

invalid="$(grep '^invalid ' <<<"$rows" || true)"
refused="$(grep '^refuse ' <<<"$rows" | cut -d' ' -f2- || true)"
changes="$(grep '^change ' <<<"$rows" | cut -d' ' -f2- || true)"

if [ -n "$invalid" ]; then
  echo "CI refused a document that is not a readable OpenTofu plan:"
  echo "${invalid#invalid - }"
  exit 1
fi
if [ -n "$refused" ]; then
  echo "CI refused an unsupported or destructive action. Do it by hand with a written reason:"
  echo "$refused"
  exit 1
fi
if [ "$plan_rc" = 0 ] && [ -n "$changes" ]; then
  echo "tofu plan reported no changes, but the plan lists some. CI refused it:"
  echo "$changes"
  exit 1
fi
if [ "$plan_rc" = 2 ] && [ "${ALLOW_CHANGES:-false}" != "true" ]; then
  echo "The plan has changes, and applies are not enabled. Nothing is applied."
  echo "Set the repository variable INFRA_ALLOW_CHANGES to true, or run the workflow by hand with allow_changes, to apply it."
  if [ -n "$changes" ]; then
    echo "$changes"
  else
    echo "The plan lists no resource, import or output change, but tofu plan reported changes."
  fi
  exit 1
fi
exit 0
