#!/usr/bin/env bash
# Page pictures before and after a change, and page checks (ADR-014).
#
# Builds the pages of two trees, serves each in turn from one
# fstp-e2e-cell with its demo sign-in, runs the Playwright project
# `screens` (e2e/screens/screens.spec.ts) against each, and compares the
# pictures (e2e/screens/report.mts). Test only: the cell holds synthetic
# data, and its demo routes never exist in a shipped cell (rule A9).
#
# Usage: tools/screens/run.sh <base-tree> <out-dir>
#   <base-tree>  a checkout of the commit to compare against, such as the
#                base of a pull request. This tree is the "after" side.
#   <out-dir>    receives before/ and after/ (one PNG per page and view,
#                and problems.jsonl), and report.md.
#
# Exit status: 0, or 1 when a page of this tree has a problem that the
# same page of the base tree does not have. Problems the base already
# has are listed in the report and do not fail the run.
#
# Environment:
#   FSTP_SCREENS_PORT     first port of the cell (default 8740)
#   FSTP_SCREENS_VIDEO=1  also record a short clip of each page (light
#                         view) as <name>.webm in before/ and after/
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
[[ $# -eq 2 ]] || { sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'; exit 64; }
BASE=$(cd "$1" && pwd)
mkdir -p "$2"
OUT=$(cd "$2" && pwd)
PORT=${FSTP_SCREENS_PORT:-8740}
TSC="$ROOT/web/node_modules/.bin/tsc"
CELL="$ROOT/target/debug/fstp-e2e-cell"
STATE="$OUT/.cell"

die() {
  printf 'screens: %s\n' "$*" >&2
  exit 1
}

[[ -x $TSC ]] || die "run npm ci in web/ first"
[[ -x $ROOT/e2e/node_modules/.bin/playwright ]] || die "run npm ci in e2e/ first"
[[ -f $BASE/web/tsconfig.json ]] || die "$BASE holds no web/ tree"

# The pages of one tree, compiled and packed as tools/demo/run.sh does.
# The base tree is compiled with this tree's tsc, which ADR-003 pins.
build_web() {
  local web=$1
  "$TSC" -p "$web/tsconfig.json"
  "$TSC" -p "$web/build"
  node "$web/dist/build/pack.js" "$web/dist" "$web/src" "$web/dist/app" shell/main.js
}

pid=
stop_cell() {
  if [[ -n $pid ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    pid=
  fi
}
trap stop_cell EXIT

# Serves `web` from a fresh cell and photographs it into `side`.
shoot() {
  local web=$1 side=$2
  rm -rf "$STATE" "${OUT:?}/$side"
  mkdir -p "$STATE"
  "$CELL" --port "$PORT" --web "$web" --manifest-out "$STATE/stack.json" --demo-signin >"$STATE/cell.log" 2>&1 &
  pid=$!
  for _ in $(seq 1 100); do
    [[ -s $STATE/stack.json ]] && break
    kill -0 "$pid" 2>/dev/null || { tail -n 50 "$STATE/cell.log" >&2; die "fstp-e2e-cell stopped"; }
    sleep 0.1
  done
  [[ -s $STATE/stack.json ]] || die "fstp-e2e-cell wrote no manifest"
  # The spec records every problem; the report decides what fails.
  (cd "$ROOT/e2e" && FSTP_E2E_STACK="$STATE/stack.json" FSTP_SCREENS_OUT="$OUT/$side" \
    node_modules/.bin/playwright test --project=screens) || true
  stop_cell
}

echo "screens: building the pages of the base tree and of this tree"
build_web "$BASE/web"
build_web "$ROOT/web"
echo "screens: building fstp-e2e-cell"
(cd "$ROOT" && CARGO_INCREMENTAL=0 cargo build -q --locked -p fstp-api-testkit --bin fstp-e2e-cell)

shoot "$BASE/web" before
shoot "$ROOT/web" after
rm -rf "$STATE"
node "$ROOT/e2e/screens/report.mts" "$OUT"
