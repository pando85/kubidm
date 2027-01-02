#!/usr/bin/env bash
# Starts the published server image three times on the same data, and takes pictures each time.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
data="$RUNNER_TEMP/data"
export DEMO_STATE="$RUNNER_TEMP/demo-state.json"
mkdir -p "$data" "$RUNNER_TEMP/plain"
# The same file without its [branding] part.
sed '/^\[branding\]/,$d' "$here/server.toml" > "$RUNNER_TEMP/plain/server.toml"
# The browser talks to the container itself: port 443 of the runner is sometimes taken.
docker network create --subnet 172.30.44.0/24 demo >/dev/null
echo "172.30.44.10 id.quillmoor.example" | sudo tee -a /etc/hosts >/dev/null

docker run --rm -v "$data:/data" -v "$RUNNER_TEMP/plain/server.toml:/data/server.toml:ro" \
  "$IMAGE" /sbin/kubidmd cert-generate

start() { # start <name> <server.toml> [more arguments]
  local name="$1" config="$2"
  shift 2
  docker rm -f kubidmd >/dev/null 2>&1 || true
  docker run --rm -v "$data:/data" -v "$here/branding:/branding:ro" -v "$config:/data/server.toml:ro" "$@" \
    "$IMAGE" /sbin/kubidmd configtest 2>&1 | grep -iE "brand|warn|error|contrast" || true
  docker run -d --name kubidmd --network demo --ip 172.30.44.10 -e KUBIDM_BINDADDRESS=0.0.0.0:443 -v "$data:/data" -v "$here/branding:/branding:ro" \
    -v "$config:/data/server.toml:ro" "$@" "$IMAGE" >/dev/null
  docker logs -f kubidmd > "$RUNNER_TEMP/server-$name.log" 2>&1 &
  for _ in $(seq 60); do
    curl -skf https://id.quillmoor.example/status >/dev/null && return 0
    sleep 1
  done
  echo "the server did not start" >&2
  cat "$RUNNER_TEMP/server-$name.log" >&2
  return 1
}

recover() {
  docker exec kubidmd /sbin/kubidmd scripting recover-account "$1" 2>/dev/null |
    grep '"output"' | tail -n 1 | jq -r '.output // empty'
}

failed=0
pictures() {
  (cd "$here/../server/core" && PHASE="$1" pnpm exec playwright test \
    --config tests/ui/playwright.config.mjs --reporter line branding_demo) || failed=1
}

start plain "$RUNNER_TEMP/plain/server.toml"
KUBIDM_E2E_IDM_ADMIN_PASSWORD="$(recover idm_admin)"
echo "::add-mask::$KUBIDM_E2E_IDM_ADMIN_PASSWORD"
KUBIDM_E2E_ADMIN_PASSWORD="$(recover admin)"
echo "::add-mask::$KUBIDM_E2E_ADMIN_PASSWORD"
export KUBIDM_E2E_IDM_ADMIN_PASSWORD KUBIDM_E2E_ADMIN_PASSWORD
pictures plain
start settings "$here/server.toml"
pictures settings
css=(-v "$here/css/override.css:/hpkg/override.css:ro")
for font in "$here"/css/fonts/*.woff2; do css+=(-v "$font:/hpkg/fonts/$(basename "$font"):ro"); done
start css "$here/server.toml" "${css[@]}"
pictures css
start quiet "$here/server.toml" "${css[@]}" -e KUBIDM_GUIDED_UI=off
pictures quiet
exit "$failed"
