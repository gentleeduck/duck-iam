#!/usr/bin/env bash
set -e

ROOT="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$ROOT/../.." && pwd)"
API_PID=""
WEB_PID=""
# The seed and the API use the file BLOGDUCK_DB names, else this one. run.sh deletes only this one, which it makes
# itself: a file BLOGDUCK_DB names is the caller's, so it is seeded but never deleted.
DEFAULT_DB="$ROOT/packages/shared/data.db"

cleanup() {
  echo ""
  echo "Shutting down..."
  [ -n "$WEB_PID" ] && kill "$WEB_PID" 2>/dev/null && echo "  Stopped frontend (PID $WEB_PID)"
  [ -n "$API_PID" ] && kill "$API_PID" 2>/dev/null && echo "  Stopped API (PID $API_PID)"
  if [ -z "${BLOGDUCK_DB:-}" ]; then
    rm -f "$DEFAULT_DB"
    echo "  Cleaned up database"
  fi
  echo "Done."
  exit 0
}

trap cleanup SIGINT SIGTERM EXIT

# The web app signs sessions with this key and the API checks them, so both get the same one: a new key each run,
# unless BLOGDUCK_SESSION_SECRET is set already.
BLOGDUCK_SESSION_SECRET="${BLOGDUCK_SESSION_SECRET:-$(bun -e 'console.log(require("node:crypto").randomBytes(32).toString("hex"))')}"
export BLOGDUCK_SESSION_SECRET

# ── 1. Build duck-iam ────────────────────────────────────────────
echo "Building @gentleduck/iam..."
cd "$REPO_ROOT/packages/duck-iam" && bun run build --silent 2>/dev/null

# ── 2. Seed database ────────────────────────────────────────────
echo "Seeding ${BLOGDUCK_DB:-$DEFAULT_DB}..."
if [ -z "${BLOGDUCK_DB:-}" ]; then rm -f "$DEFAULT_DB"; fi
cd "$ROOT/packages/shared" && bun run src/seed.ts

# ── 3. Start API ────────────────────────────────────────────────
echo ""
echo "Starting API on http://localhost:3001 ..."
cd "$ROOT/packages/api" && bun src/main.ts &
API_PID=$!
sleep 2

# ── 4. Start frontend ──────────────────────────────────────────
echo "Starting frontend on http://localhost:3003 ..."
cd "$ROOT/packages/web" && bun run dev &
WEB_PID=$!

echo ""
echo "════════════════════════════════════════════════"
echo "  API:      http://localhost:3001"
echo "  Frontend: http://localhost:3003"
echo ""
echo "  Users: alice (viewer), bob (editor), charlie (admin)"
echo ""
echo "  Press Ctrl+C to stop everything"
echo "════════════════════════════════════════════════"
echo ""

wait
