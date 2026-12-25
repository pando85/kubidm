#!/usr/bin/env bash
# Run kubeconform on the manifests from stdin, and try again if it fails: it downloads the
# schemas, and a failed download must not fail the chart checks.
#
# All arguments are passed to kubeconform. Every failure is retried, so a manifest that does
# not match its schema still fails, only later. Downloaded schemas are kept in
# KUBECONFORM_CACHE, so that another attempt only fetches what is missing.
#
#   KUBECONFORM_CACHE        schema cache directory (default: a temporary one)
#   KUBECONFORM_ATTEMPTS     how often to run it (default 4)
#   KUBECONFORM_RETRY_DELAY  seconds before the second attempt, doubled each time (default 10)
set -euo pipefail

attempts="${KUBECONFORM_ATTEMPTS:-4}"
delay="${KUBECONFORM_RETRY_DELAY:-10}"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cache="${KUBECONFORM_CACHE:-$work/cache}"
mkdir -p "$cache"
cat > "$work/manifests.yaml"

for ((attempt = 1; ; attempt++)); do
    status=0
    kubeconform -cache "$cache" "$@" < "$work/manifests.yaml" || status=$?
    if ((status == 0 || attempt >= attempts)); then
        exit "$status"
    fi
    echo "kubeconform failed (attempt $attempt of $attempts), trying again in ${delay}s" >&2
    sleep "$delay"
    delay=$((delay * 2))
done
