#!/bin/sh
# sets up tacitd, its virtual security key and tacitctl as docs/linux-setup.md does by hand, built from this checkout or from an unpacked release (bin/ next to this script) with the panel too, or on its own as a release's install.sh, which fetches that release first
# usage: sh install.sh [--dry-run] [--uninstall] [--confirm-recovery]
#   --dry-run           shows each command and changes nothing
#   --uninstall         takes the programs and services away again, never the vault
#   --confirm-recovery  a new vault asks for the two recovery keys typed back, to check they were saved (off by default while Tacit is alpha)
# run it as yourself: it asks before anything, and uses sudo only for the system pieces. run again, it reinstalls and restarts and keeps the vault
set -eu
cd "$(dirname "$0")"

vault=$HOME/.local/share/tacit/vault
bin=$HOME/.local/bin
units=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user
apps=${XDG_DATA_HOME:-$HOME/.local/share}
# the AppImage's insdies, when the panel brings its own Qt
panel_lib=$HOME/.local/lib/tacit-panel
user=$(id -un)
out=target/release
# an unpacked release: the binaries are already built
release=
if [ -x bin/tacitd ] && [ ! -e Cargo.toml ]; then
    release=1
    out=bin
fi
# "REPO TAG TARBALL SHA256" in the install.sh attached to a release, filled in by tools/release-build.sh
fetch=
dry=
mode=install
no_confirm=--no-confirm-recovery

say() { printf '%s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() {
    printf 'install.sh: %s\n' "$*" >&2
    exit 1
}
has() { command -v "$1" >/dev/null 2>&1; }
# download FILE URL: Ubuntu's desktop has wget but not curl
download() {
    if has curl; then
        curl -fL --proto '=https' -o "$1" "$2"
    else
        wget -O "$1" "$2"
    fi
}
run() {
    printf '+ %s\n' "$*"
    [ -n "$dry" ] || "$@"
}
put() {
    printf '+ write %s\n' "$1"
    [ -n "$dry" ] || { mkdir -p "$(dirname "$1")" && printf '%s\n' "$2" >"$1"; }
}
# yes unless the answer starts with n
ask() {
    if [ -n "$dry" ]; then
        say "$1 [dry run: yes]"
        return 0
    fi
    printf '%s [Y/n] ' "$1"
    read -r answer || answer=n
    case $answer in [nN]*) return 1 ;; esac
}

for a in "$@"; do
    case $a in
    --dry-run) dry=1 ;;
    --uninstall) mode=uninstall ;;
    --confirm-recovery) no_confirm= ;;
    # already the default, v0.1.1 docs name it
    --no-confirm-recovery) ;;
    -h | --help)
        sed -n '2,7p' "$0" | cut -c3-
        exit 0
        ;;
    *) die "unknown option $a (--dry-run, --uninstall, --confirm-recovery)" ;;
    esac
done

[ "$(id -u)" -ne 0 ] || die "run it as yourself, not as root: it asks for sudo where it needs it"
[ "$(uname -s)" = Linux ] || die "this is the Linux setup"
# tacitctl init and the questions read the terminal, even with stdin redirected
if [ ! -t 0 ] && [ -z "$dry" ]; then
    { true </dev/tty; } 2>/dev/null || die "it asks questions, so it needs a terminal (ssh -t over ssh)"
    exec </dev/tty
fi
systemctl --user show-environment >/dev/null 2>&1 || die "needs systemd and your user session's manager (systemctl --user)"

# on its own, as the install.sh attached to a release
if [ -z "$release" ] && [ ! -e Cargo.toml ]; then
    [ -n "$fetch" ] || die "run it from a checkout, from an unpacked release, or as the install.sh attached to a release"
    read -r repo tag tarball sum <<EOF
$fetch
EOF
    has curl || has wget || die "needs curl or wget to fetch $tarball"
    cache=${XDG_CACHE_HOME:-$HOME/.cache}/tacit
    say "fetching $tarball from $repo's release $tag into $cache"
    # just the one release in here, older ones go
    rm -rf "$cache"
    mkdir -p "$cache"
    download "$cache/$tarball" "https://github.com/$repo/releases/download/$tag/$tarball"
    (cd "$cache" && printf '%s  %s\n' "$sum" "$tarball" | sha256sum -c - >/dev/null) ||
        die "$tarball doesn't match the hash in this install.sh, so it isn't what the release built"
    tar -C "$cache" -xzf "$cache/$tarball"
    rm "$cache/$tarball"
    exec sh "$cache/${tarball%.tar.gz}/install.sh" "$@"
fi

family=other
if [ -r /etc/os-release ]; then
    case $(. /etc/os-release && echo " ${ID:-} ${ID_LIKE:-} ") in
    *" arch "*) family=arch ;;
    *" fedora "*) family=fedora ;;
    *" debian "* | *" ubuntu "*) family=debian ;;
    esac
fi
# pkg ARCH DEBIAN FEDORA OTHER: the package name on this *dih*steo
pkg() {
    case $family in
    arch) echo "$1" ;;
    debian) echo "$2" ;;
    fedora) echo "$3" ;;
    *) echo "$4" ;;
    esac
}

uninstall() {
    ask "take tacitd, tacitctl, tacit-uhid and the panel away? the vault in $vault stays" || exit 1
    if [ -e "$units/tacitd.service" ]; then
        run systemctl --user disable --now tacitd
    fi
    for f in "$units/tacitd.service" "$units/tacitd.service.d/pinentry.conf" "$bin/tacitd" "$bin/tacitctl" "$bin/tacit-panel" \
        "$apps/applications/tacit-panel.desktop" "$apps/icons/hicolor/scalable/apps/tacit-panel.svg"; do
        [ ! -e "$f" ] || run rm "$f"
    done
    [ ! -d "$panel_lib" ] || run rm -r "$panel_lib"
    [ ! -d "$units/tacitd.service.d" ] || run rmdir --ignore-fail-on-non-empty "$units/tacitd.service.d"
    run systemctl --user daemon-reload
    if [ -e /etc/systemd/system/tacit-uhid@.service ]; then
        run sudo systemctl disable --now "tacit-uhid@$user"
    fi
    system=
    for f in /etc/systemd/system/tacit-uhid@.service /usr/local/bin/tacit-uhid /etc/modules-load.d/tacit-uhid.conf; do
        [ ! -e "$f" ] || { run sudo rm "$f" && system=1; }
    done
    [ -z "$system" ] || run sudo systemctl daemon-reload
    if [ -e /etc/udev/rules.d/70-tacit-tpm.rules ]; then
        run sudo rm /etc/udev/rules.d/70-tacit-tpm.rules
        run sudo udevadm control --reload
        run sudo udevadm trigger --subsystem-match=tpmrm
    fi
    say "done. the vault is still in $vault: export what matters first ($PWD/$out/tacitctl export $vault), then rm -r it if you want it gone"
}

if [ "$mode" = uninstall ]; then
    uninstall
    exit 0
fi

# rustup puts cargo here without touching this shell's PATH
[ ! -x "$HOME/.cargo/bin/cargo" ] || PATH=$HOME/.cargo/bin:$PATH
rust_ok() {
    has cargo && has rustc || return 1
    minor=$(rustc --version | sed -n 's/^rustc 1\.\([0-9]*\).*/\1/p')
    [ "${minor:-0}" -ge 85 ]
}

missing=
if [ -n "$release" ]; then
    : # built already, so no Rust or compiler
elif ! rust_ok; then
    case $family in
    arch | fedora)
        ! has cargo || die "Rust is older than 1.85 or has no toolchain set up (rustup default stable), sort that first"
        missing="$missing $(pkg rust - cargo -)"
        ;;
    *) die "needs Rust 1.85 or newer: rustup from https://rustup.rs (a distro's own Rust is often older), then run this again" ;;
    esac
fi
if [ -z "$release" ]; then
    has cc || has gcc || has clang || missing="$missing $(pkg base-devel build-essential gcc a-C-compiler)"
    has pkg-config || missing="$missing $(pkg pkgconf pkg-config pkgconf-pkg-config pkg-config)"
fi
has gdbus || missing="$missing $(pkg glib2 libglib2.0-bin glib2 gdbus)"

tpm=
[ ! -e /dev/tpmrm0 ] || tpm=1
if [ -n "$release" ]; then
    # release binaries are built with TPM support, so they need tpm2-tss even without a TPM
    # debian's runtime package names have the library version in them, libtss2-dev pulls in whichever they are
    # the loader says what's missing when tacitctl starts (Mint has esys from systemd but not tctildr)
    # the TPM's device plugin only gets opened at run time, so it's looked up in ldconfig (in /sbin on debian, off a user's PATH)
    if "$out/tacitctl" 2>&1 >/dev/null | grep -q 'error while loading shared libraries' ||
        { [ -n "$tpm" ] && ! { ldconfig -p || /sbin/ldconfig -p; } 2>/dev/null | grep -q 'libtss2-tcti-device\.so\.0 '; }; then
        missing="$missing $(pkg tpm2-tss libtss2-dev tpm2-tss tpm2-tss)"
    fi
elif [ -n "$tpm" ]; then
    pkg-config --exists tss2-esys 2>/dev/null || missing="$missing $(pkg tpm2-tss libtss2-dev tpm2-tss-devel tpm2-tss-development-files)"
fi

# the release's panel runs on the system's Qt (6.5 or newer, with Qt Quick) if it can take an offscreen shot
system_qt() {
    shot=$(mktemp -d)
    QT_QPA_PLATFORM=offscreen TACIT_PANEL_SHOT=$shot/shot.png timeout 20 "$out/tacit-panel" >/dev/null 2>&1 && [ -s "$shot/shot.png" ]
    ok=$?
    rm -rf "$shot"
    return $ok
}
panel=
if [ -n "$release" ]; then
    if system_qt; then
        panel=system
    else
        panel=bundled
        # Arch and Fedora have a new enough Qt a package away, Debian and Ubuntu often don't
        case $family in
        arch | fedora) missing="$missing $(pkg qt6-declarative - qt6-qtdeclarative -)" ;;
        esac
        has curl || has wget || [ -e "$(cut -d' ' -f3 panel.sha256)" ] || missing="$missing curl"
    fi
fi

graphical() {
    for p in pinentry-gnome3 pinentry-qt pinentry-qt5 pinentry-gtk pinentry-gtk-2; do
        if has "$p"; then
            command -v "$p"
            return 0
        fi
    done
    return 1
}
# pinentry is set when the system's default is missing or only works in a terminal
pick_pinentry() {
    pinentry=
    default=$(command -v pinentry || true)
    if [ -n "$default" ]; then
        case $(readlink -f "$default") in *curses* | *tty*) default= ;; esac
    fi
    [ -n "$default" ] || pinentry=$(graphical)
}
pick_pinentry || missing="$missing $(pkg pinentry pinentry-gnome3 pinentry-gnome3 a-graphical-pinentry)"

# the packages go in after the one question below, which lists them
if [ -n "$missing" ]; then
    case $family in
    arch) set -- pacman -S --needed --noconfirm $missing ;;
    debian) set -- apt-get install -y $missing ;;
    fedora) set -- dnf install -y $missing ;;
    *) die "missing:$missing, install those and run this again" ;;
    esac
fi

[ -n "${WAYLAND_DISPLAY:-}${DISPLAY:-}" ] || warn "no graphical session here, and tacitd asks for its PIN and clicks in a window"
if [ -z "$tpm" ]; then
    say ""
    say "This computer has no TPM (/dev/tpmrm0), so its key will be a file behind your PIN, and someone with a copy of the disk can guess the PIN with only Argon2 in the way. Fine for trying Tacit, in a VM too, not for real accounts. A VM can usually be given a virtual TPM."
fi

# a vault folder without local/ came from another computer, through Syncthing
if [ -d "$vault/local" ]; then
    vault_do=keep
elif [ -d "$vault" ] && [ -n "$(ls -A "$vault")" ]; then
    vault_do=join
else
    vault_do=init
fi

say ""
say "This will:"
[ -z "$missing" ] || say "- with sudo: install$missing ($1)"
if [ -n "$release" ]; then
    say "- put tacitd and tacitctl from this release in $bin, and tacitd's user service in $units"
    case $panel:$missing in
    system:*) say "- put the panel, tacit-panel, in $bin and your app menu, on this system's Qt" ;;
    # on the Qt about to be installed, if it does
    bundled:*qt6*) say "- put the panel, tacit-panel, in $bin and your app menu" ;;
    bundled:*) say "- put the panel, tacit-panel, in $bin and your app menu, with its own Qt (this system's is missing or older than 6.5), unpacked in $panel_lib" ;;
    esac
else
    say "- build tacitd, tacitctl and tacit-uhid here (a few minutes the first time)"
    say "- put tacitd and tacitctl in $bin, and tacitd's user service in $units"
fi
say "- with sudo: tacit-uhid in /usr/local/bin and its service tacit-uhid@$user, which makes the virtual key while your tacitd is connected"
[ -z "$tpm" ] || say "- with sudo: a udev rule that lets whoever is at the seat use the TPM"
[ -e /dev/uhid ] || say "- with sudo: load the uhid module, now and at every boot"
[ -n "$tpm" ] || say "- keep this computer's key in a file behind your PIN, with no TPM (above)"
case $vault_do in
keep) say "- keep the vault already in $vault, and restart tacitd" ;;
join) say "- join the vault synced into $vault as a new computer, then start tacitd" ;;
init) say "- make a vault in $vault, then start tacitd" ;;
esac
ask "go on?" || exit 1

if [ -n "$missing" ]; then
    [ "$family" != debian ] || run sudo apt-get update
    run sudo "$@"
    if [ -z "$dry" ]; then
        [ -n "$release" ] || rust_ok || die "Rust still isn't there or is older than 1.85"
        if [ "$panel" = bundled ] && system_qt; then
            panel=system
        fi
        # arch's pinentry ships pinentry-gnome3 even without gcr, so its own default goes first
        pick_pinentry || warn "still no graphical pinentry, and tacitd needs one for its PIN"
    fi
fi

if [ -z "$release" ]; then
    features=
    [ -z "$tpm" ] || features=--features=tacitd/tpm,tacitctl/tpm
    run cargo build --release --locked -p tacitd -p tacitctl -p tacit-uhid $features
fi
run install -D -m 755 "$out/tacitd" "$bin/tacitd"
run install -D -m 755 "$out/tacitctl" "$bin/tacitctl"

# the AppImage named in panel.sha256: next to this script, or fetched from the release in RELEASE, and checked either way
bundle() {
    read -r repo tag <RELEASE
    file=$(cut -d' ' -f3 panel.sha256)
    if [ ! -e "$file" ]; then
        run download "$file" "https://github.com/$repo/releases/download/$tag/$file"
    fi
    [ -n "$dry" ] || sha256sum -c panel.sha256 >/dev/null || die "$file doesn't match panel.sha256, so it isn't what this release built"
    [ ! -d "$panel_lib" ] || run rm -r "$panel_lib"
    # unpacked once here, so it runs without FUSE, which Ubuntu 24.04 doesn't have by default
    run chmod +x "$file"
    run mkdir -p "$panel_lib.tmp"
    [ -n "$dry" ] || (cd "$panel_lib.tmp" && "$OLDPWD/$file" --appimage-extract >/dev/null)
    run mv "$panel_lib.tmp/squashfs-root" "$panel_lib"
    run rmdir "$panel_lib.tmp"
    put "$bin/tacit-panel" "$(printf '#!/bin/sh\nexec "%s/AppRun" "$@"' "$panel_lib")"
    run chmod 755 "$bin/tacit-panel"
}
case $panel in
system)
    [ ! -d "$panel_lib" ] || run rm -r "$panel_lib"
    run install -D -m 755 "$out/tacit-panel" "$bin/tacit-panel"
    ;;
bundled) bundle ;;
esac
if [ -n "$panel" ]; then
    # the full path, since a desktop session's PATH often lacks ~/.local/bin
    put "$apps/applications/tacit-panel.desktop" "$(sed "s|^Exec=.*|Exec=$bin/tacit-panel|" dist/tacit-panel.desktop)"
    run install -D -m 644 dist/tacit-panel.svg "$apps/icons/hicolor/scalable/apps/tacit-panel.svg"
fi

run sudo install -m 755 "$out/tacit-uhid" /usr/local/bin/tacit-uhid
run sudo install -m 644 dist/systemd/tacit-uhid@.service /etc/systemd/system/
if [ -n "$tpm" ]; then
    run sudo install -m 644 dist/udev/70-tacit-tpm.rules /etc/udev/rules.d/
    run sudo udevadm control --reload
    run sudo udevadm trigger --subsystem-match=tpmrm
fi
if [ ! -e /dev/uhid ]; then
    run sudo modprobe uhid
    run sudo sh -c 'echo uhid >/etc/modules-load.d/tacit-uhid.conf'
fi
run sudo systemctl daemon-reload
run sudo systemctl enable "tacit-uhid@$user"
run sudo systemctl restart "tacit-uhid@$user"

run install -D -m 644 dist/systemd/tacitd.service "$units/tacitd.service"
if [ -n "$pinentry" ]; then
    put "$units/tacitd.service.d/pinentry.conf" "$(printf '[Service]\nEnvironment=TACIT_PINENTRY=%s' "$pinentry")"
elif [ -e "$units/tacitd.service.d/pinentry.conf" ]; then
    run rm "$units/tacitd.service.d/pinentry.conf"
fi
# the user manager needs the display for pinentry. most desktops give it, some only after this
had_display=
systemctl --user show-environment | grep -q -E '^(WAYLAND_)?DISPLAY=' && had_display=1
for v in DISPLAY WAYLAND_DISPLAY XAUTHORITY; do
    if printenv "$v" >/dev/null; then
        run systemctl --user import-environment "$v"
    fi
done
run systemctl --user daemon-reload

tpm_env=
[ -z "$tpm" ] || tpm_env=TACIT_TPM=device:/dev/tpmrm0
case $vault_do in
keep) say "keeping the vault in $vault" ;;
join)
    say ""
    say "Now joining. Syncthing has to say the folder is up to date first: joining from an older slot table makes a fork the other computer has to resolve. Its .stignore on both computers needs the line /local. It asks for the vault password and both recovery keys, then a PIN for this computer."
    ask "is the folder up to date?" || die "run this again once Syncthing has caught up"
    run env $tpm_env "$bin/tacitctl" join "$vault"
    ;;
init)
    say ""
    say "Now the vault. It asks for a PIN for this computer and a vault password, then shows two recovery keys of 24 words each. Write them on paper and keep the two apart: the password and both keys are the way back in if this computer is lost, and what adding or removing a computer needs."
    [ -z "$tpm" ] || say "If this TPM has no lockout password (common, and usual in a VM), anyone who can reach it can reset its count of wrong PINs, so the PIN has to be at least 12 characters, like a password."
    if [ -n "$no_confirm" ]; then
        say "While Tacit is alpha they aren't asked for again, so nothing checks that you saved them (--confirm-recovery asks)."
    else
        say "Then it asks you to type each one back, to check it was saved."
    fi
    run mkdir -p "$(dirname "$vault")"
    run env $tpm_env "$bin/tacitctl" init "$vault" $no_confirm
    ;;
esac

since=$(date '+%Y-%m-%d %H:%M:%S')
run systemctl --user enable tacitd
run systemctl --user restart tacitd
up=
if [ -z "$dry" ]; then
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
        if journalctl --user -u tacitd --since "$since" -o cat 2>/dev/null | grep -q 'the virtual key is up'; then
            up=1
            break
        fi
        sleep 1
    done
fi
# browsers open the key's hidraw node, which systemd's fido_id and uaccess hand to whoever is logged in at the screen
node=
if [ -n "$up" ]; then
    udevadm settle -t 5 2>/dev/null || sleep 1
    for u in /sys/class/hidraw/*/device/uevent; do
        ! grep -qx 'HID_NAME=Tacit' "$u" 2>/dev/null || node=/dev/$(basename "$(dirname "$(dirname "$u")")")
    done
fi

say ""
if [ -n "$up" ]; then
    say "Tacit is running, and the virtual key is up."
    if [ -n "$node" ] && ! { [ -r "$node" ] && [ -w "$node" ]; }; then
        warn "browsers can't open the virtual key, $node isn't yours. systemd gives a security key to whoever is logged in at the computer's screen, so log in there as $user (getfacl $node shows who has it)"
    fi
elif [ -z "$dry" ] && systemctl --user is-active --quiet tacitd; then
    say "tacitd is running, but the virtual key didn't show up in its log yet: journalctl --user -u tacitd and systemctl status tacit-uhid@$user say why."
elif [ -z "$dry" ]; then
    die "tacitd didn't start: journalctl --user -u tacitd says why"
fi
# snapd's u2f-devices only lets a snap open the keys on its list, matched by USB vendor and product, which a uhid device has no parent for
for s in firefox chromium; do
    if snap list "$s" >/dev/null 2>&1; then
        warn "your $s is a snap, which only opens the security keys on snapd's list, and Tacit's isn't on it. Chrome from google.com/chrome or Firefox from Mozilla's apt repository work"
    fi
done
for f in org.mozilla.firefox org.chromium.Chromium com.google.Chrome com.brave.Browser; do
    if flatpak info "$f" >/dev/null 2>&1 && ! flatpak info --show-permissions "$f" 2>/dev/null | grep -q '^devices=.*all'; then
        warn "the flatpak $f can't open devices, so it can't see the key: flatpak override --user --device=all $f"
    fi
done
say "- Try a passkey: on https://webauthn.io register, and when the browser asks where to keep it, pick a security key. tacitd asks for your PIN in a window."
say "- Logins and TOTP: tacitctl add $vault --title example --username me --generate, then tacitctl list $vault (docs/linux-setup.md in the repository, Use it)."
[ -z "$panel" ] || say "- Or open Tacit from your app menu (tacit-panel), a window over the same vault."
say "- Tacit is unaudited: add its passkeys next to the ways you already sign in, never instead of them."
say "- sh install.sh --uninstall takes it away again, and leaves the vault."
case :$PATH: in *:"$bin":*) ;; *) say "- $bin isn't on your PATH yet, so tacitctl needs its full path until it is." ;; esac
[ -n "$had_display" ] || say "- Your desktop didn't hand the display to systemd's user manager. If the PIN window doesn't show after you log in again, run: systemctl --user import-environment DISPLAY WAYLAND_DISPLAY XAUTHORITY && systemctl --user restart tacitd"
