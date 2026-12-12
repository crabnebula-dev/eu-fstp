#!/usr/bin/env bash
# Serves the pages of this tree for a look in a browser (ADR-014).
#
# Builds the pages with tsc as tools/screens/run.sh does, and starts one
# fstp-e2e-cell with its demo sign-in and synthetic data. Open the demo
# page it prints, choose a scene, then "Sign in as" one of its people.
# Test only: the demo routes never exist in a shipped cell (rule A9).
#
# Usage: tools/screens/serve.sh
#
# Ctrl-C stops the cell and removes its state.
#
# Environment:
#   FSTP_SCREENS_PORT     first port of the cell (default 8740); the
#                         cell takes this port and the next three
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
[[ $# -eq 0 ]] || { sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 64; }
PORT=${FSTP_SCREENS_PORT:-8740}
TSC="$ROOT/web/node_modules/.bin/tsc"
TARGET="${CARGO_TARGET_DIR:-$ROOT/target}"
[[ $TARGET = /* ]] || TARGET="$ROOT/$TARGET"
CELL="$TARGET/debug/fstp-e2e-cell"

die() {
  printf 'serve: %s\n' "$*" >&2
  exit 1
}

[[ -x $TSC ]] || die "run npm ci in web/ first"

echo "serve: building the pages"
"$TSC" -p "$ROOT/web/tsconfig.json"
"$TSC" -p "$ROOT/web/build"
node "$ROOT/web/dist/build/pack.js" "$ROOT/web/dist" "$ROOT/web/src" "$ROOT/web/dist/app" shell/main.js
echo "serve: building fstp-e2e-cell"
(cd "$ROOT" && CARGO_INCREMENTAL=0 cargo build -q --locked --target-dir "$TARGET" \
  -p fstp-api-testkit --bin fstp-e2e-cell -p fstp-assessor --bin fstp-assessor)

TMP=${TMPDIR:-/tmp}
STATE=$(mktemp -d "${TMP%/}/fstp-serve.XXXXXX")
pid=
stop() {
  if [[ -n $pid ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -rf "$STATE"
}
trap stop EXIT
trap 'exit 130' INT TERM

"$CELL" --port "$PORT" --web "$ROOT/web" --manifest-out "$STATE/stack.json" --demo-signin >"$STATE/cell.log" 2>&1 &
pid=$!
for _ in $(seq 1 100); do
  [[ -s $STATE/stack.json ]] && break
  kill -0 "$pid" 2>/dev/null || { tail -n 50 "$STATE/cell.log" >&2; die "fstp-e2e-cell stopped"; }
  sleep 0.1
done
[[ -s $STATE/stack.json ]] || die "fstp-e2e-cell wrote no manifest"

read -r control origin < <(node -e '
  const m = JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8"));
  console.log(m.cells.a.control, m.cells.a.origin);
' "$STATE/stack.json")

cat <<EOF

  Demo page   $control/demo
              Choose a scene there, then a "Sign in as" link.
  Pages       $origin/app/
  Cell log    $STATE/cell.log

  Open the links in Chromium or Chrome: a name under .localhost is a
  secure context there, so passkeys work over plain HTTP.
  Ctrl-C stops the cell.

EOF
wait "$pid"
