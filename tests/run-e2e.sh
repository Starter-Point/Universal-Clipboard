#!/bin/sh
# Fresh server + browser e2e. Screenshots go to $1 (default ./shots).
set -e
OUT=$(realpath "${1:-./shots}"); mkdir -p "$OUT"
cd "$(dirname "$0")/.."
docker build -q -t ucb-server:dev . >/dev/null
docker rm -f ucb-e2e >/dev/null 2>&1 || true
docker run -d --name ucb-e2e -e UCB_MAX_ITEM_MB=50 -v "$PWD/dist":/app/web/download:ro ucb-server:dev >/dev/null
trap 'docker logs ucb-e2e > "$OUT/server.log" 2>&1; docker rm -f ucb-e2e >/dev/null' EXIT
docker volume create ucb-pw >/dev/null
docker run --rm -v ucb-pw:/pw -w /pw -e PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 node:22-alpine sh -c '[ -d node_modules/playwright ] || (npm init -y >/dev/null && npm i -s playwright@1.64.1)'
# same network namespace → http://localhost is a secure context (WebCrypto needs one)
docker run --rm --network container:ucb-e2e -v ucb-pw:/pw -v "$PWD/tests":/t:ro -v "$OUT":/out \
  mcr.microsoft.com/playwright:v1.64.1-noble node /t/e2e.js http://localhost:8080 /out
