#!/bin/sh
# Starts the development server for the browser tests in the background, or starts it again with
# other settings: KUBIDM_GUIDED_UI=full ./start_server.sh LOG_FILE
set -e

log="$1"
cd "$(dirname "$0")/../../../.."

pkill -INT -x kubidmd || true
for _ in $(seq 1 30); do
    pgrep -x kubidmd >/dev/null || break
    sleep 1
done

./scripts/run_insecure_dev_server.sh >"$log" 2>&1 &
pid=$!
for _ in $(seq 1 300); do
    if curl --fail --silent --insecure https://localhost:8443/ui/login >/dev/null; then
        exit 0
    fi
    kill -0 "$pid" 2>/dev/null || break
    sleep 2
done
cat "$log"
exit 1
