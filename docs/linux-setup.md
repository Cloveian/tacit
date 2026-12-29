# Running Tacit on Linux

How to set up `tacitd`, its virtual security key, `tacitctl` and the panel on a Linux desktop, and a second computer next to it. [The spec for `tacitd`](spec/tacitd.md) says exactly what each piece does.

Tacit is unaudited, and for now it's for a computer one person logs in to: another user at the same seat (fast user switching) would get the virtual key and the TPM while their session is the active one. Add its passkeys next to the ways you already sign in to a site, never instead of them, and keep the vault's recovery keys and password somewhere safe before you put anything real in it.

## What it needs

- Rust, to build it.
- A TPM 2.0 and the `tpm2-tss` library (`tpm2-tss` on Arch, `libtss2-dev` on Debian and Ubuntu). Without a TPM the device key is a file behind the PIN, which only costs a thief Argon2 work per guess, so that is for trying it out only.
- systemd, for the two services and for `fido_id`, which hands the virtual key to you like a real one.
- `gdbus` (from GLib, on nearly every desktop), which `tacitd` uses to hear the screen locking and the machine going to sleep. Without it anything that would only need a click asks for the PIN.
- A graphical `pinentry` (`pinentry-qt`, `pinentry-gnome3` or `pinentry-gtk`), the same one GnuPG uses. `tacitd` asks for your PIN and for each click through it.

## The quick way

`./install.sh` in the repository does every step below as yourself, asking before it starts and using sudo only for the system pieces: it checks for what's missing and offers to install it (Arch, Debian and Ubuntu, Fedora; on Debian and Ubuntu Rust comes from rustup), builds, installs, makes the vault (or joins one Syncthing brought, on a second computer) and starts `tacitd`. Without a TPM, in a VM for example, it says what that costs before its one question. `--dry-run` shows each command without changing anything, `--confirm-recovery` has it ask for the recovery keys typed back (skipped by default while Tacit is alpha), running it again rebuilds and restarts and keeps the vault, and `--uninstall` takes it all away again except the vault.

## From a release, without building

Each release on GitHub has the same programs already built, for x86_64 Linux with glibc 2.35 or newer (Debian 12, Ubuntu 22.04 and later, Fedora, Arch): `tacit-VERSION-x86_64-linux.tar.gz`, the panel with its own Qt as `tacit-panel-VERSION-x86_64.AppImage`, `install.sh` and `SHA256SUMS`. Download that `install.sh` and run it, with the same flags as the quick way:

```
sh install.sh
```

It fetches the tarball with curl or wget into `~/.cache/tacit`, checks it against the hash written into it when the release was built, unpacks it, and runs the `install.sh` inside, which does everything the quick way does except building. Running the one inside an unpacked tarball does the same without the fetch. It asks one question, after listing everything it will do, packages included, and then installs those without asking again. The PIN, the password and the recovery keys come after that.

At the end it checks what would stop a browser seeing the virtual key: that its `/dev/hidraw` node is yours (systemd gives a security key to whoever is logged in at the screen), that Firefox or Chromium isn't a snap (snapd only lets a snap open the keys on its list, matched by USB vendor and product, so Chrome from google.com or Firefox from Mozilla's apt repository instead), and that a Firefox, Chromium, Chrome or Brave flatpak can open devices (`flatpak override --user --device=all` when it can't).

It needs no Rust or compiler, only the `tpm2-tss` library, which a release's programs load even on a computer without a TPM (`tpm2-tss` on Arch and Fedora, `libtss2-dev` on Debian and Ubuntu, offered like the rest). It puts the panel in too, with an entry in your app menu: built against the system's Qt when that's 6.5 or newer with Qt Quick, which it finds out by opening the panel offscreen once, and otherwise the AppImage, which it takes from next to the script or fetches from the same release, checks against `panel.sha256` and unpacks to `~/.local/lib/tacit-panel`, so it runs without FUSE. Debian 12 and Ubuntu 24.04 get the AppImage, since their Qt is 6.4. It bundles Qt 6.5.3 under the LGPL, with its notices in `usr/share/doc/tacit-panel`. `sh install.sh --uninstall` takes the panel away with the rest. The hashes come from the same release, the tarball's in `install.sh` and the AppImage's in the tarball, so they catch a broken download, not a release someone replaced.

To make one, `sh tools/release.sh VERSION` builds it here inside an `ubuntu:22.04` container (Docker or Podman) into `target/dist`, and pushing a tag `vVERSION` has the release workflow build the same and attach it to a draft release, which is published by hand.

## Trying it first

`tools/try-tacitd.sh` builds everything and runs `tacitd` with its virtual key from the repository, without installing anything, on a vault in `~/.local/share/tacit/try` that it makes on the first run. It runs `tacit-uhid` as you, so it only works where your user can already open `/dev/uhid`. Ctrl-C stops both.

## Build and install

From the repository:

```
cargo install --locked --path crates/tacitd --features tpm --root ~/.local
cargo install --locked --path crates/tacitctl --features tpm --root ~/.local
cargo install --locked --path crates/tacit-uhid --root /tmp/tacit-uhid
sudo install -m 755 /tmp/tacit-uhid/bin/tacit-uhid /usr/local/bin/
```

`tacitd` and `tacitctl` go in `~/.local/bin` and run as you. `tacit-uhid` runs as root, so it goes where only root can change it.

## The system pieces

```
sudo install -m 644 dist/udev/70-tacit-tpm.rules /etc/udev/rules.d/
sudo udevadm control --reload && sudo udevadm trigger
sudo install -m 644 'dist/systemd/tacit-uhid@.service' /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now "tacit-uhid@$USER"
```

The udev rule gives `/dev/tpmrm0` to whoever is at the seat, so `tacitd` can use the TPM without being in the `tss` group. `tacit-uhid@you` waits on `/run/tacit-uhid/you.sock` for your `tacitd`, and makes the virtual key while it is connected.

## Make the vault

```
mkdir -p ~/.local/share/tacit
TACIT_TPM=device:/dev/tpmrm0 tacitctl init ~/.local/share/tacit/vault
```

It asks for a PIN for this computer and a vault password, then shows two recovery keys of 24 words each. Write them on paper, keep the two apart, and type them back when it asks (`--no-confirm-recovery` skips that, and then nothing checks they were saved). The password and both keys are the way back in if every device is lost, and what every admin change needs (adding a computer, revoking one).

## Start `tacitd`

```
install -D -m 644 dist/systemd/tacitd.service ~/.config/systemd/user/tacitd.service
systemctl --user daemon-reload
systemctl --user enable --now tacitd
journalctl --user -u tacitd -f
```

The journal should say "the virtual key is up". If the PIN prompt never shows, the user manager probably lacks your display: `systemctl --user import-environment DISPLAY WAYLAND_DISPLAY XAUTHORITY` and restart it. To pick a pinentry other than the system's default, `systemctl --user edit tacitd` and add `Environment=TACIT_PINENTRY=/usr/bin/pinentry-qt` under `[Service]`. A vault folder somewhere else goes in the same place, as a new `ExecStart=` line after an empty one.

## Use it

- Passkeys: on a site's passkey settings, add a passkey, and when the browser asks where to keep it, pick a security key. Signing in goes through "security key" too, since browsers don't list a security key's passkeys in autofill. `tacitd` asks for your PIN each time, as a security key with a fingerprint reader asks for a finger.
- Logins: `tacitctl add ~/.local/share/tacit/vault --title bank --username me --password -` (or `--generate`; `-` asks for it, so it stays out of `ps` and the shell's history, same with `--totp -`), `tacitctl list DIR`, `tacitctl get DIR bank --show`, `tacitctl totp DIR bank`. While `tacitd` runs they go through it, and it asks for a click or the PIN.
- `tacitctl status` says what `tacitd` has open, `tacitctl lock` drops every key, and `tacitctl log` shows the last 200 requests: when, what, which program asked, how it ended, and the site or item.
- Export: `tacitctl export ~/.local/share/tacit/vault > tacit-export.age` asks for the PIN, the vault password and both recovery keys (with `tacitd` running, the password and keys in the terminal and then the PIN in its prompt; exporting is an admin action, a gate on top of the PIN, which on its own still opens each login with `get`), then writes every login and passkey in the Credential Exchange Format other managers import, encrypted with age to a passphrase it asks for (left empty on a terminal, it makes up eight words and shows them once), or with `--to age1...` to an age key. `age -d tacit-export.age` opens it. `--plain` writes the JSON unencrypted, and can't go with `--to`.
- The admin commands (`enroll`, `revoke`, `passwd`, `checkpoint`, `commit`) open the folder themselves. When `tacitd` is running, they ask it to pause while they work, and it takes the folder back when they finish. They ask for every secret first (the password and both recovery keys, plus the PIN, a new PIN or a new password where the command takes one), then pause, so browsers and other programs get an error only for the few seconds the command takes.

## The panel

`tacit-panel` is a window for the same everyday things: the list with a search, copying a user name or password (gone from the clipboard after 30 seconds), showing a password for 30 seconds, a TOTP code with its countdown, adding and editing logins with a password made for you, and deleteing. Every one of those still goes through `tacitd`'s prompt. A release's `install.sh` puts it in, the one in the repository leaves it out for now, so from a checkout it's built by hand. It needs Qt 6.5 or newer with its development files (`qt6-base` and `qt6-declarative` on Arch, `qt6-base-dev`, `qt6-base-dev-tools`, `qt6-declarative-dev`, `qt6-declarative-dev-tools` and `qmake6` on Debian and Ubuntu, `qt6-qtbase-devel` and `qt6-qtdeclarative-devel` on Fedora), which Debian 12 and Ubuntu 24.04 don't have, they stop at Qt 6.4:

```
cargo install --locked --path crates/tacit-panel --root ~/.local
tacit-panel
```

It talks to whatever `tacitd` runs as you, so it needs nothing else set up. A password typed into a window can't be wiped from that window's memory, so the panel never takes one: the PIN stays in `tacitd`'s prompt, and new passwords are made for you. One you ask to see stays in the panel's memory until that memory is reused.

For testing only, `TACIT_PANEL_TYPED=1 tacit-panel` adds a typed password and a TOTP secret to the new and edit forms, so you can try real logins without `tacitctl`. What's typed there stays in the panel's memory the same way, so it's off unless asked for, and it goes once the panel has an input of its own that keeps nothing (todo).

## A second computer

Share the vault folder with Syncthing, but never `local/`, which holds the device's own key and counters. In the shared folder's `.stignore` on both computers:

```
/local
```

On the second computer, wait until Syncthing says the folder is up to date: `join` builds on the newest slot table it finds there, and joining from an older one makes a fork that has to be resolved on the first computer. Do the same install and system steps, then, with no `tacitd` running there yet:

```
TACIT_TPM=device:/dev/tpmrm0 tacitctl join ~/.local/share/tacit/vault
```

It asks for the vault password and both recovery keys, and a PIN for this computer. The new slot table goes back to the first computer through Syncthing, and its `tacitd` picks it up on its next request. Then start `tacitd` on the second computer.

## If every device is gone

`tacitctl recover DIR` opens a copy of the folder with the password and both recovery keys, without any device, and lists or exports (`--export`) what is in it. A new computer then joins from that copy as above.

## Not there yet

- The admin commands go around `tacitd`, which pauses for them, not through it.
- The virtual key has no extensions (no PRF or `hmac-secret`), uses an all-zero AAGUID and a product ID that isn't allocated.
- No trusted *dih*splay.
