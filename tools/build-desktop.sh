#!/bin/sh
# Builds the desktop client in Docker: Linux .deb and Windows NSIS installer → dist/,
# signs them for the auto-updater and writes dist/latest.json.
# The server serves dist/ at /download/; installed apps
# check <server>/download/latest.json and update themselves.
#
# Usage: tools/build-desktop.sh [linux|windows|all]
# Signing key (never in git): $UCB_SIGNING_DIR/updater.key + updater.pass, default $HOME/.config/clipboard.
# Create one with: tauri signer generate -w updater.key  (put its .pub into tauri.conf.json → plugins.updater.pubkey)
# Bump "version" in desktop/src-tauri/tauri.conf.json for every release, and build "all":
# latest.json lists only the platforms built in this run.
set -e
cd "$(dirname "$0")/.."
WHAT=${1:-all}
OUT=$(realpath -m "${UCB_DIST:-dist}"); mkdir -p "$OUT"   # UCB_DIST: build somewhere else than the served dist/
KEYS=${UCB_SIGNING_DIR:-$HOME/.config/clipboard}
[ -f "$KEYS/updater.key" ] || { echo "missing $KEYS/updater.key (updater signing key)"; exit 1; }
docker build -q -t ucb-desktop-build -f tools/docker/Dockerfile.desktop tools/docker >/dev/null
docker volume create ucb-cargo >/dev/null; docker volume create ucb-target >/dev/null
docker run --rm -v "$PWD":/src -v ucb-cargo:/usr/local/cargo/registry -v ucb-target:/target -v "$KEYS":/keys:ro -v "$OUT":/out \
  -e CARGO_TARGET_DIR=/target -e CARGO_BUILD_JOBS=${UCB_JOBS:-2} -e WHAT="$WHAT" -w /src/desktop/src-tauri ucb-desktop-build sh -ec '
  export TAURI_SIGNING_PRIVATE_KEY="$(cat /keys/updater.key)" TAURI_SIGNING_PRIVATE_KEY_PASSWORD="$(cat /keys/updater.pass)"
  [ -f icons/icon.ico ] || tauri icon ../../web/icon-512.png -o icons >/dev/null
  mkdir -p /out
  rm -f /out/*.sig
  if [ "$WHAT" != windows ]; then
    rm -rf /target/release/bundle/deb
    tauri build --bundles deb
    cp /target/release/bundle/deb/*.deb /out/universal-clipboard-debian-amd64.deb
    cp /target/release/bundle/deb/*.deb.sig /out/universal-clipboard-debian-amd64.deb.sig
  fi
  if [ "$WHAT" != linux ]; then
    rm -rf /target/x86_64-pc-windows-gnu/release/bundle/nsis
    tauri build --target x86_64-pc-windows-gnu --bundles nsis
    cp /target/x86_64-pc-windows-gnu/release/bundle/nsis/*-setup.exe /out/universal-clipboard-windows-x64-setup.exe
    cp /target/x86_64-pc-windows-gnu/release/bundle/nsis/*-setup.exe.sig /out/universal-clipboard-windows-x64-setup.exe.sig
  fi
  # update manifest; {{base}} is replaced by the server with its own public URL
  node -e "
    const fs = require(\"fs\"), d = \"/out/\";
    const j = { version: require(\"./tauri.conf.json\").version, notes: \"\", pub_date: new Date().toISOString(), platforms: {} };
    for (const [k, f] of [[\"windows-x86_64-nsis\", \"universal-clipboard-windows-x64-setup.exe\"], [\"linux-x86_64-deb\", \"universal-clipboard-debian-amd64.deb\"]])
      if (fs.existsSync(d + f + \".sig\")) j.platforms[k] = { signature: fs.readFileSync(d + f + \".sig\", \"utf8\").trim(), url: \"{{base}}/download/\" + f + \"?v=\" + j.version }  /* ?v= gets past CDN caches */;
    fs.writeFileSync(d + \"latest.json\", JSON.stringify(j, null, 2));
    console.log(\"latest.json:\", j.version, Object.keys(j.platforms).join(\", \"));
  "
  ls -la /out'
