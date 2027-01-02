# shellcheck shell=bash
# Pulling images for the container test scripts.

# pull_image <image>: a registry answers with an error now and then, so try up to four times.
# An image that cannot be pulled still fails. CONTAINER_ENGINE chooses the engine.
pull_image() {
    local image="$1" pause
    for pause in 5 15 45; do
        "${CONTAINER_ENGINE:-docker}" pull -q "${image}" && return 0
        echo "pull of ${image} failed, next try in ${pause}s" >&2
        sleep "${pause}"
    done
    "${CONTAINER_ENGINE:-docker}" pull -q "${image}"
}

# ensure_image <image>: pulls the image if it is not here yet.
ensure_image() {
    "${CONTAINER_ENGINE:-docker}" image inspect "$1" >/dev/null 2>&1 || pull_image "$1"
}
