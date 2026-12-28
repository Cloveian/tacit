#!/bin/sh
# builds a release on Ubuntu 22.04, so the binaries ask for glibc 2.35 and run on Debian 12, Ubuntu 22.04 and newer, Fedora and Arch
# usage: sh tools/release-build.sh VERSION   (as root: tools/release.sh runs it in a container, .github/workflows/release.yml on its runner)
# makes in target/dist:
#   tacit-VERSION-x86_64-linux.tar.gz   tacitd, tacitctl, tacit-uhid and tacit-panel with install.sh, for a system with Qt 6.5 or newer
#   tacit-panel-VERSION-x86_64.AppImage  the panel with its own Qt, for systems whose Qt is older (Ubuntu 24.04, Debian 12)
#   install.sh                           on its own, fetches and checks the tarball and runs the install.sh inside it
#   SHA256SUMS
set -eu
ver=${1:?which version, like v0.1.0}
repo=${GITHUB_REPOSITORY:-Cloveian/tacit}
# the oldest Qt the panel takes, so the binary also runs on any newer one a system has
qt=6.5.3
cd "$(dirname "$0")/.."
root=$PWD
out=$root/target/dist
built=${CARGO_TARGET_DIR:-$root/target}/release
name=tacit-$ver-x86_64-linux
appimage=tacit-panel-$ver-x86_64.AppImage

grep -q 'VERSION_ID="22.04"' /etc/os-release || echo "release-build.sh: not Ubuntu 22.04, so the binaries may want a newer glibc than the release says" >&2

export DEBIAN_FRONTEND=noninteractive
apt-get update
# tpm2-tss to link against; the xcb libraries are what Qt's xcb plugin needs, so linuxdeploy finds and bundles them
apt-get install -y --no-install-recommends build-essential pkg-config curl ca-certificates file patchelf python3-pip \
    libtss2-dev libgl1-mesa-dev libegl1-mesa-dev libfontconfig1-dev libfreetype6-dev libxkbcommon-dev libxkbcommon-x11-0 \
    libdbus-1-3 libx11-xcb1 libxcb-cursor0 libxcb-icccm4 libxcb-image0 libxcb-keysyms1 libxcb-randr0 libxcb-render-util0 \
    libxcb-shape0 libxcb-xinerama0 libxcb-xkb1 libwayland-client0 libwayland-cursor0 libwayland-egl1

if ! command -v cargo >/dev/null; then
    [ -x "$HOME/.cargo/bin/cargo" ] || curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable
    PATH=$HOME/.cargo/bin:$PATH
fi
cargo --version >/dev/null 2>&1 || rustup default stable

if [ ! -x "/opt/qt/$qt/gcc_64/bin/qmake" ]; then
    python3 -m pip install --quiet aqtinstall
    # from /tmp, it leaves aqtinstall.log wherever it runs
    (cd /tmp && python3 -m aqt install-qt linux desktop "$qt" gcc_64 -O /opt/qt)
fi
export QMAKE=/opt/qt/$qt/gcc_64/bin/qmake

cargo build --release --locked -p tacitd -p tacitctl -p tacit-uhid -p tacit-panel --features tacitd/tpm,tacitctl/tpm

rm -rf "$out"
mkdir -p "$out/tools"

# the panel with Qt bundled. linuxdeploy runs as an AppImage itself, unpacked since a container has no FUSE
export APPIMAGE_EXTRACT_AND_RUN=1
for t in linuxdeploy/linuxdeploy/releases/download/continuous/linuxdeploy-x86_64.AppImage \
    linuxdeploy/linuxdeploy-plugin-qt/releases/download/continuous/linuxdeploy-plugin-qt-x86_64.AppImage; do
    curl -fsSL -o "$out/tools/$(basename "$t")" "https://github.com/$t"
done
chmod +x "$out/tools/"*.AppImage
sha256sum "$out/tools/"*.AppImage
cp web/favicon.svg "$out/tacit-panel.svg"
(
    cd "$out"
    export PATH=$out/tools:$PATH LD_LIBRARY_PATH=/opt/qt/$qt/gcc_64/lib
    QML_SOURCES_PATHS=$root/crates/tacit-panel/qml EXTRA_PLATFORM_PLUGINS="libqwayland-generic.so;libqoffscreen.so" \
        EXTRA_QT_MODULES=waylandclient \
        linuxdeploy-x86_64.AppImage --appdir AppDir -e "$built/tacit-panel" \
        -d "$root/dist/tacit-panel.desktop" -i tacit-panel.svg --plugin qt
    # aqt's Qt comes without its licence files, and the LGPL wants them with the libraries and a way to the source
    doc=AppDir/usr/share/doc/tacit-panel
    mkdir -p "$doc"
    cp "$root/LICENSE" "$root/NOTICE" "$doc/"
    # Ubuntu's own copy: www.gnu.org timed out from GitHub's runner and failed a release
    cp /usr/share/common-licenses/LGPL-3 "$doc/LGPL-3.0.txt"
    cat >"$doc/THIRD-PARTY" <<EOF
tacit-panel $ver, built from $repo at the tag $ver.

This AppImage bundles Qt $qt (qtbase, qtdeclarative, qtwayland), unmodified, under the GNU Lesser General Public
License version 3 (LGPL-3.0.txt here, which builds on the GPL version 3 in LICENSE). Its source is at
https://download.qt.io/archive/qt/${qt%.*}/$qt/single/ and you may swap the libraries in usr/lib for your own build.
It also bundles the ICU libraries that come with Qt (Unicode License, https://github.com/unicode-org/icu/blob/main/LICENSE)
and libraries from Ubuntu 22.04, whose copyright files are in the folders next to this one.

The panel's own third-party code (end-4's illogical-impulse components and shapes, Material Symbols Rounded) is listed
in its About sheet and in the README of $repo.
EOF
    LDAI_OUTPUT=$appimage linuxdeploy-x86_64.AppImage --appdir AppDir --output appimage
)

# the plain build, for systems that have Qt 6.5 or newer themselves
stage=$out/$name
mkdir -p "$stage/bin" "$stage/dist"
for b in tacitd tacitctl tacit-uhid tacit-panel; do
    install -m 755 "$built/$b" "$stage/bin/$b"
    strip "$stage/bin/$b"
done
# cxx-qt points the panel at the Qt it was built with, /opt/qt, which won't be there
patchelf --remove-rpath "$stage/bin/tacit-panel"
cp -r dist/systemd dist/udev dist/tacit-panel.desktop "$stage/dist/"
cp "$out/tacit-panel.svg" "$stage/dist/"
cp install.sh LICENSE NOTICE README.md "$stage/"
# install.sh reads these to fetch and check the AppImage when the system's Qt is too old
printf '%s %s\n' "$repo" "$ver" >"$stage/RELEASE"
(cd "$out" && sha256sum "$appimage") >"$stage/panel.sha256"
tar -C "$out" -czf "$out/$name.tar.gz" "$name"

# the attached install.sh, with the tarball's hash in its fetch= line
sum=$(cd "$out" && sha256sum "$name.tar.gz" | cut -d' ' -f1)
sed "s|^fetch=\$|fetch=\"$repo $ver $name.tar.gz $sum\"|" install.sh >"$out/install.sh"
grep -q "^fetch=\"$repo " "$out/install.sh" || {
    echo "release-build.sh: install.sh has no empty fetch= line to fill in" >&2
    exit 1
}
chmod 755 "$out/install.sh"

(cd "$out" && sha256sum install.sh "$name.tar.gz" "$appimage" >SHA256SUMS && cat SHA256SUMS)
