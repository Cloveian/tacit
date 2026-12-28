#!/bin/sh
# builds a release here the way the release workflow does, inside an ubuntu:22.04 container, to try before tagging
# usage: sh tools/release.sh VERSION   (needs docker or podman; the result is in target/dist, publish it with gh release create)
set -eu
ver=${1:?which version, like v0.1.0}
cd "$(dirname "$0")/.."
engine=$(command -v podman || command -v docker) || { echo "release.sh: needs podman or docker" >&2; exit 1; }
# its own target dir and caches, so the container's build never mixes with this computer's
mkdir -p target/release-container/cargo target/release-container/rustup target/release-container/target target/release-container/qt
"$engine" run --rm -v "$PWD:/src" -w /src \
    -v "$PWD/target/release-container/cargo:/root/.cargo" \
    -v "$PWD/target/release-container/rustup:/root/.rustup" \
    -v "$PWD/target/release-container/qt:/opt/qt" \
    -e CARGO_TARGET_DIR=/src/target/release-container/target \
    -e GITHUB_REPOSITORY="${GITHUB_REPOSITORY:-Cloveian/tacit}" \
    -e OWNER="$(id -u):$(id -g)" -e ENGINE="$(basename "$engine")" \
    ubuntu:22.04 sh -c '
        sh tools/release-build.sh "$1"; s=$?
        # docker runs as root, so what it wrote goes back to whoever ran this. rootless podman maps that already
        [ "$ENGINE" != docker ] || chown -R "$OWNER" target/dist target/release-container
        exit $s' sh "$ver"
