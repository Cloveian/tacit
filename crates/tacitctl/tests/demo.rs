// drives the real binary through the demo: make a vault, use it, lose the device, recover
#[cfg(test)]
#[cfg(feature = "tpm")]
#[path = "../../tacit-tpm/tests/common/swtpm.rs"]
mod swtpm;

#[cfg(test)]
mod demo {
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    const PIN: &str = "2468";
    const PASSWORD: &str = "correct horse battery";

    struct Out {
        ok: bool,
        out: String,
        err: String,
    }

    fn tacitctl(args: &[&str], env: &[(&str, &str)]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_tacitctl"));
        c.args(args)
            .env_remove("TACIT_PIN")
            .env_remove("TACIT_PASSWORD")
            .env_remove("TACIT_TPM")
            .envs(env.iter().copied())
            .stdin(Stdio::null());
        c
    }

    fn run(args: &[&str], env: &[(&str, &str)]) -> Out {
        let o = tacitctl(args, env).output().unwrap();
        Out {
            ok: o.status.success(),
            out: String::from_utf8_lossy(&o.stdout).into_owned(),
            err: String::from_utf8_lossy(&o.stderr).into_owned(),
        }
    }

    // the 24 words after "Recovery key N of 2"
    fn key_words(init_out: &str, n: usize) -> String {
        let at = init_out.find(&format!("Recovery key {n} of 2")).unwrap();
        let block: Vec<&str> = init_out[at..].lines().skip(1).take(4).collect();
        block
            .iter()
            .flat_map(|l| l.split_whitespace())
            .filter(|w| w.chars().all(|c| c.is_ascii_lowercase()))
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("tacitctl-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
        std::fs::create_dir_all(to).unwrap();
        for e in std::fs::read_dir(from).unwrap().flatten() {
            let t = to.join(e.file_name());
            if e.file_type().unwrap().is_dir() {
                copy_dir(&e.path(), &t);
            } else {
                std::fs::copy(e.path(), t).unwrap();
            }
        }
    }

    #[test]
    fn a_vault_is_made_used_and_recovered_without_the_device() {
        let d = dir("demo");
        let dir = d.to_str().unwrap();
        let pin = [("TACIT_PIN", PIN)];
        let both = [("TACIT_PIN", PIN), ("TACIT_PASSWORD", PASSWORD)];

        let init = run(&["init", dir, "--no-confirm-recovery"], &both);
        assert!(init.ok, "{}", init.err);
        let (k1, k2) = (key_words(&init.out, 1), key_words(&init.out, 2));
        assert_eq!((k1.split(' ').count(), k2.split(' ').count()), (24, 24));

        let add = run(
            &[
                "add",
                dir,
                "--title",
                "bank",
                "--username",
                "me@example.com",
                "--password",
                "hunter2",
                "--totp",
                "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                "--notes",
                "branch 12",
            ],
            &pin,
        );
        assert!(add.ok, "{}", add.err);
        assert!(run(&["add", dir, "--title", "mail", "--generate"], &pin).ok);

        let list = run(&["list", dir], &pin);
        assert!(
            list.out.contains("bank") && list.out.contains("mail") && list.out.contains("2 items")
        );

        // a secret isn't printed unless asked
        let get = run(&["get", dir, "bank"], &pin);
        assert!(get.out.contains("branch 12") && !get.out.contains("hunter2"));
        assert!(
            run(&["get", dir, "bank", "--show"], &pin)
                .out
                .contains("hunter2")
        );

        let code = run(&["totp", dir, "bank"], &pin).out;
        assert!(
            code.split_whitespace()
                .next()
                .is_some_and(|c| c.len() == 6 && c.bytes().all(|b| b.is_ascii_digit()))
        );

        assert!(run(&["edit", dir, "bank", "--password", "hunter3"], &pin).ok);
        assert!(
            run(&["get", dir, "bank", "--show"], &pin)
                .out
                .contains("hunter3")
        );
        assert!(run(&["rm", dir, "mail"], &pin).ok);
        assert!(run(&["list", dir], &pin).out.contains("1 item"));

        // nothing readable on disk
        let mut all = Vec::new();
        for e in walk(&d) {
            all.extend(std::fs::read(e).unwrap());
        }
        for secret in [
            "hunter2",
            "hunter3",
            "bank",
            "branch 12",
            "me@example.com",
            PASSWORD,
        ] {
            assert!(
                !all.windows(secret.len()).any(|w| w == secret.as_bytes()),
                "{secret} is on disk in the clear"
            );
        }

        let wrong = run(&["list", dir], &[("TACIT_PIN", "0000")]);
        assert!(!wrong.ok && wrong.err.contains("wrong PIN") && wrong.out.is_empty());

        // two logins with one title: the title is ambiguous, the id from list isn't
        assert!(run(&["add", dir, "--title", "dup"], &pin).ok);
        assert!(run(&["add", dir, "--title", "dup"], &pin).ok);
        let ambiguous = run(&["get", dir, "dup"], &pin);
        assert!(!ambiguous.ok && ambiguous.err.contains("several items"));
        let listed = run(&["list", dir], &pin).out;
        let id = listed.lines().find(|l| l.contains("dup")).unwrap();
        assert!(run(&["get", dir, &id[..8]], &pin).ok);
        assert!(run(&["rm", dir, &id[..8]], &pin).ok);
        assert!(run(&["rm", dir, "dup"], &pin).ok);

        // a write that died before its rename is skipped, a damaged file isn't
        let entries = d.join("entries");
        let some_dir = std::fs::read_dir(&entries)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        std::fs::write(some_dir.join("abcd.tmp"), b"half").unwrap();
        assert!(run(&["list", dir], &pin).ok);
        let victim = std::fs::read_dir(&some_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.extension().is_none())
            .unwrap();
        let mut bytes = std::fs::read(&victim).unwrap();
        bytes[0] ^= 1;
        std::fs::write(&victim, &bytes).unwrap();
        let damaged = run(&["list", dir], &pin);
        assert!(damaged.ok && damaged.err.contains("doesn't match its name"));
        bytes[0] ^= 1;
        std::fs::write(&victim, &bytes).unwrap();

        // path 1: the password and the two printed keys, no PIN and no device key
        let rec = |password: &str, a: &str, b: &str| {
            run(
                &["recover", dir],
                &[
                    ("TACIT_PASSWORD", password),
                    ("TACIT_RECOVERY_1", a),
                    ("TACIT_RECOVERY_2", b),
                ],
            )
        };
        let ok = rec(PASSWORD, &k1, &k2);
        assert!(ok.ok, "{}", ok.err);
        assert!(ok.out.contains("bank") && ok.out.contains("1 item"));
        assert!(rec(PASSWORD, &k2, &k1).ok);
        assert!(!rec("wrong horse", &k1, &k2).ok);
        assert!(!rec(PASSWORD, &k1, &k1).ok);
        assert!(
            rec(PASSWORD, &k1.replacen(' ', "x ", 1), &k2)
                .err
                .contains("isn't in the list")
        );
        let mut words: Vec<&str> = k1.split(' ').collect();
        words.swap(3, 4);
        assert!(!rec(PASSWORD, &words.join(" "), &k2).ok);

        std::fs::remove_dir_all(&d).unwrap();
    }

    fn walk(d: &PathBuf) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                out.extend(walk(&p));
            } else {
                out.push(p);
            }
        }
        out
    }

    #[test]
    fn a_password_and_totp_given_as_dash_are_read_from_stdin() {
        let d = dir("dash");
        let dd = d.to_str().unwrap();
        let both = [("TACIT_PIN", PIN), ("TACIT_PASSWORD", PASSWORD)];
        assert!(run(&["init", dd, "--no-confirm-recovery"], &both).ok);
        let add = |title| {
            let args = [
                "add",
                dd,
                "--title",
                title,
                "--password",
                "-",
                "--totp",
                "-",
            ];
            tacitctl(&args, &[("TACIT_PIN", PIN)])
        };
        let mut child = add("bank")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(
            &mut child.stdin.take().unwrap(),
            b"hunter2 two\r\nGEZDGNBVGY3TQOJQ\n",
        )
        .unwrap();
        let o = child.wait_with_output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let got = run(&["get", dd, "bank", "--show"], &both);
        assert!(got.out.contains("password  hunter2 two\n"), "{}", got.out);
        assert!(got.out.contains("totp"), "{}", got.out);
        // a `< file` too, the seed read on from where the password ended
        let input = dir("dash-in");
        std::fs::write(&input, b"pw1!\nGEZDGNBVGY3TQOJQ\n").unwrap();
        let o = add("shop")
            .stdin(std::fs::File::open(&input).unwrap())
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let got = run(&["get", dd, "shop", "--show"], &both);
        assert!(got.out.contains("password  pw1!\n"), "{}", got.out);
        let _ = std::fs::remove_file(&input);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn with_tacitd_stopped_a_passkey_lists_by_its_site_shows_its_fields_and_cant_be_edited() {
        use tacit_core::keys::KeyKind;
        let d = dir("passkey");
        let dd = d.to_str().unwrap();
        let both = [("TACIT_PIN", PIN), ("TACIT_PASSWORD", PASSWORD)];
        assert!(run(&["init", dd, "--no-confirm-recovery"], &both).ok);
        {
            let _held = tacitd::device::hold(&d).unwrap();
            let mut o = tacitd::opening::open_pin(&d, PIN.as_bytes()).unwrap();
            let fields: [(&str, KeyKind, &[u8]); 5] = [
                ("rp", KeyKind::Index, b"example.com"),
                ("cred", KeyKind::Index, &[0xab; 16]),
                ("user", KeyKind::Index, b"u1"),
                ("username", KeyKind::Index, b"alice"),
                ("key", KeyKind::Uv, &[1; 32]),
            ];
            let e = o
                .vault
                .put([5; 16], &fields, &mut tacitd::rng::SysRng)
                .unwrap();
            tacitd::opening::save(&o, &e).unwrap();
        }
        let pin = [("TACIT_PIN", PIN)];
        let list = run(&["list", dd], &pin);
        assert!(
            list.out.contains("example.com (passkey)") && list.out.contains("alice"),
            "{}",
            list.out
        );
        let got = run(&["get", dd, "example.com"], &pin);
        assert!(
            got.out.contains(&format!("cred      {}", "ab".repeat(16))),
            "{}",
            got.out
        );
        assert!(
            !got.out.lines().any(|l| l.starts_with("key")),
            "{}",
            got.out
        );
        let edit = run(&["edit", dd, "example.com", "--title", "x"], &pin);
        assert!(
            !edit.ok && edit.err.contains("only changed through the browser"),
            "{}",
            edit.err
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_recovery_key_not_typed_back_leaves_no_vault() {
        let d = dir("confirm");
        let mut child = Command::new(env!("CARGO_BIN_EXE_tacitctl"))
            .args(["init", d.to_str().unwrap()])
            .env("TACIT_PIN", PIN)
            .env("TACIT_PASSWORD", PASSWORD)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(&mut child.stdin.take().unwrap(), b"no\nno\nno\n").unwrap();
        let o = child.wait_with_output().unwrap();
        assert!(!o.status.success());
        assert!(String::from_utf8_lossy(&o.stderr).contains("not confirmed"));
        assert!(!d.exists());
    }

    #[test]
    fn the_guided_demo_runs_through_and_keeps_its_vault_only_when_asked() {
        let r = run(&["demo", "--fast", "--keep"], &[]);
        assert!(r.ok, "{}", r.err);
        for act in [
            "1. make a vault",
            "found in 0 of",
            "refused: bad signature, ignored",
            "every login came back",
            "what is a stand-in",
        ] {
            assert!(r.out.contains(act), "missing {act:?} in:\n{}", r.out);
        }
        assert!(!r.out.contains("\x1b["), "colour off when not a terminal");
        let kept = r.out.split("the vault is still in ").nth(1).unwrap().trim();
        assert!(
            std::path::Path::new(kept)
                .join("laptop")
                .join("tables")
                .is_dir()
        );
        std::fs::remove_dir_all(kept).unwrap();
    }

    #[test]
    fn a_second_device_is_enrolled_edits_on_its_own_and_comes_back_through_a_sync() {
        let (a, b) = (dir("two-a"), dir("two-b"));
        let (da, db) = (a.to_str().unwrap(), b.to_str().unwrap());
        let (pa, pb) = ([("TACIT_PIN", PIN)], [("TACIT_PIN", "1357")]);
        let init = run(
            &["init", da, "--no-confirm-recovery"],
            &[("TACIT_PIN", PIN), ("TACIT_PASSWORD", PASSWORD)],
        );
        assert!(init.ok, "{}", init.err);
        let (k1, k2) = (key_words(&init.out, 1), key_words(&init.out, 2));
        assert!(run(&["add", da, "--title", "wifi", "--password", "one"], &pa).ok);

        // the ceremony needs the password and both keys, and a wrong one makes nothing
        let ceremony = |password: &str| {
            run(
                &["enroll", da, db],
                &[
                    ("TACIT_PASSWORD", password),
                    ("TACIT_RECOVERY_1", &k1),
                    ("TACIT_RECOVERY_2", &k2),
                    ("TACIT_NEW_PIN", "1357"),
                ],
            )
        };
        let wrong = ceremony("wrong horse");
        assert!(!wrong.ok && !b.exists(), "{}", wrong.err);
        let done = ceremony(PASSWORD);
        assert!(done.ok, "{}", done.err);

        // the new device has the login, and the old one's PIN doesn't open it
        assert!(run(&["list", db], &pb).out.contains("wifi"));
        assert!(!run(&["list", db], &pa).ok);

        // both change the same field, then sync
        assert!(run(&["edit", da, "wifi", "--password", "from a"], &pa).ok);
        assert!(run(&["edit", db, "wifi", "--password", "from b"], &pb).ok);
        assert!(run(&["add", db, "--title", "only on b"], &pb).ok);
        let synced = run(&["sync", da, db], &[]);
        assert!(synced.ok, "{}", synced.err);
        for (d, p) in [(da, &pa), (db, &pb)] {
            let get = run(&["get", d, "wifi", "--show"], p);
            assert!(get.out.contains("concurrent values"), "{}", get.out);
            assert!(get.out.contains("from a") && get.out.contains("from b"));
            assert!(run(&["list", d], p).out.contains("only on b"));
        }

        // writing over both settles it on both
        assert!(run(&["edit", da, "wifi", "--password", "settled"], &pa).ok);
        assert!(run(&["sync", da, db], &[]).ok);
        let get = run(&["get", db, "wifi", "--show"], &pb);
        assert!(get.out.contains("settled") && !get.out.contains("concurrent"));
        for d in [&a, &b] {
            std::fs::remove_dir_all(d).unwrap();
        }
    }

    #[test]
    fn a_new_computer_joins_in_the_synced_folder_and_both_see_each_others_logins() {
        let (a, b) = (dir("join-a"), dir("join-b"));
        let (da, db) = (a.to_str().unwrap(), b.to_str().unwrap());
        let (pa, pb) = ([("TACIT_PIN", PIN)], [("TACIT_PIN", "1357")]);
        let init = run(
            &["init", da, "--no-confirm-recovery"],
            &[("TACIT_PIN", PIN), ("TACIT_PASSWORD", PASSWORD)],
        );
        assert!(init.ok, "{}", init.err);
        let (k1, k2) = (key_words(&init.out, 1), key_words(&init.out, 2));
        assert!(run(&["add", da, "--title", "wifi", "--password", "one"], &pa).ok);

        // what Syncthing would bring over: the objects, never local/
        std::fs::create_dir_all(&b).unwrap();
        assert!(run(&["sync", da, db], &[]).ok);
        assert!(!b.join("local").exists());
        let join = |password: &str| {
            run(
                &["join", db],
                &[
                    ("TACIT_PASSWORD", password),
                    ("TACIT_RECOVERY_1", &k1),
                    ("TACIT_RECOVERY_2", &k2),
                    ("TACIT_NEW_PIN", "1357"),
                ],
            )
        };
        let wrong = join("wrong horse");
        assert!(
            wrong.err.contains("don't open this vault") && !b.join("local").exists(),
            "{}",
            wrong.err
        );
        let done = join(PASSWORD);
        assert!(done.ok, "{}", done.err);
        assert!(b.join("local/index.key").exists());
        // a second join on the same folder is refused, the device it has stays
        let key = std::fs::read(b.join("local/device.key")).unwrap();
        let again = join(PASSWORD);
        assert!(
            !again.ok && again.err.contains("already has a device"),
            "{}",
            again.err
        );
        assert_eq!(std::fs::read(b.join("local/device.key")).unwrap(), key);

        // the joined folder is a device: its own PIN opens it, and writes go both ways through a sync
        assert!(run(&["list", db], &pb).out.contains("wifi"));
        assert!(run(&["add", db, "--title", "mail"], &pb).ok);
        assert!(run(&["sync", da, db], &[]).ok);
        assert!(run(&["list", da], &pa).out.contains("mail"));
        for d in [&a, &b] {
            std::fs::remove_dir_all(d).unwrap();
        }
    }

    #[test]
    fn an_export_needs_the_password_and_both_keys_and_is_age_unless_plain() {
        let a = dir("export");
        let da = a.to_str().unwrap();
        let init = run(
            &["init", da, "--no-confirm-recovery"],
            &[("TACIT_PIN", PIN), ("TACIT_PASSWORD", PASSWORD)],
        );
        assert!(init.ok, "{}", init.err);
        let (k1, k2) = (key_words(&init.out, 1), key_words(&init.out, 2));
        assert!(
            run(
                &["add", da, "--title", "wifi", "--password", "hunter2"],
                &[("TACIT_PIN", PIN)]
            )
            .ok
        );
        let export = |password: &str, extra: &[&str]| {
            let mut args = vec!["export", da];
            args.extend(extra);
            run(
                &args,
                &[
                    ("TACIT_PIN", PIN),
                    ("TACIT_PASSWORD", password),
                    ("TACIT_RECOVERY_1", &k1),
                    ("TACIT_RECOVERY_2", &k2),
                    ("TACIT_EXPORT_PASSPHRASE", "a long export passphrase"),
                ],
            )
        };
        // right PIN and keys, wrong password: nothing on stdout
        let wrong = export("wrong horse", &[]);
        assert!(!wrong.ok && wrong.out.is_empty(), "{}", wrong.err);
        assert!(
            wrong.err.contains("password and both recovery keys"),
            "{}",
            wrong.err
        );
        let sealed = export(PASSWORD, &[]);
        assert!(sealed.ok, "{}", sealed.err);
        assert!(sealed.out.starts_with("-----BEGIN AGE ENCRYPTED FILE-----"));
        assert!(!sealed.out.contains("hunter2"));
        let plain = export(PASSWORD, &["--plain"]);
        assert!(
            plain.ok && plain.out.contains("\"hunter2\"") && plain.out.contains("\"basic-auth\"")
        );
        std::fs::remove_dir_all(&a).unwrap();
    }

    #[test]
    fn a_revoked_device_reads_what_it_had_and_nothing_after_and_a_commit_retires_it() {
        let (a, b) = (dir("rev-a"), dir("rev-b"));
        let (da, db) = (a.to_str().unwrap(), b.to_str().unwrap());
        let (pa, pb) = ([("TACIT_PIN", PIN)], [("TACIT_PIN", "1357")]);
        let init = run(
            &["init", da, "--no-confirm-recovery"],
            &[("TACIT_PIN", PIN), ("TACIT_PASSWORD", PASSWORD)],
        );
        let (k1, k2) = (key_words(&init.out, 1), key_words(&init.out, 2));
        let ceremony = [
            ("TACIT_PASSWORD", PASSWORD),
            ("TACIT_RECOVERY_1", k1.as_str()),
            ("TACIT_RECOVERY_2", k2.as_str()),
            ("TACIT_NEW_PIN", "1357"),
        ];
        assert!(run(&["add", da, "--title", "wifi", "--password", "one"], &pa).ok);
        let enrolled = run(&["enroll", da, db], &ceremony);
        assert!(enrolled.ok, "{}", enrolled.err);
        let phone: String = enrolled
            .out
            .split("enrolled device ")
            .nth(1)
            .unwrap()
            .chars()
            .take(8)
            .collect();
        assert!(run(&["list", db], &pb).out.contains("wifi"));

        // the phone is stolen: revoked from the laptop
        // revoking cant be undone, so 2 characters of the ID are refused
        let short = run(
            &["revoke", da, &phone[..2]],
            &[pa[0], ceremony[0], ceremony[1], ceremony[2]],
        );
        assert!(
            !short.ok && short.err.contains("at least 4"),
            "{}",
            short.err
        );
        let revoked = run(
            &["revoke", da, &phone],
            &[pa[0], ceremony[0], ceremony[1], ceremony[2]],
        );
        assert!(revoked.ok, "{}", revoked.err);
        // a commit waits for the laptop to re-seal and ack, which it does by opening
        let early = run(&["commit", da], &ceremony);
        assert!(
            early.ok || early.err.contains("can't commit yet"),
            "{}",
            early.err
        );
        assert!(run(&["list", da], &pa).out.contains("wifi"));
        let commit = run(&["commit", da], &ceremony);
        assert!(commit.ok, "{}{}", commit.out, commit.err);
        let list = run(&["list", da], &pa);
        assert!(list.ok && list.out.contains("wifi"), "{}", list.err);
        let old_epoch_seals = std::fs::read_dir(a.join("seals"))
            .unwrap()
            .flatten()
            .flat_map(|d| std::fs::read_dir(d.path()).unwrap().flatten())
            .filter(|f| f.file_name().to_string_lossy().starts_with("1-"))
            .count();
        assert_eq!(
            old_epoch_seals, 0,
            "the commit took the old epoch's seals with it"
        );
        // and the rest of what it retired: old tables, the original copy of the login, older summaries
        let count = |sub: &str| {
            let mut n = 0;
            let mut todo = vec![a.join(sub)];
            while let Some(p) = todo.pop() {
                for e in std::fs::read_dir(p).unwrap().flatten() {
                    if e.path().is_dir() {
                        todo.push(e.path());
                    } else {
                        n += 1;
                    }
                }
            }
            n
        };
        assert_eq!(count("tables"), 1, "only the commit's table is left");
        let sig_dirs = std::fs::read_dir(a.join("sigs")).unwrap().count();
        assert_eq!(sig_dirs, 1, "and only its signatures");
        assert_eq!(count("entries"), 1, "wifi, as its re-seal");
        assert_eq!(
            count("summaries"),
            2,
            "the newest and the last one with an ack"
        );

        // what the laptop writes now is sealed to the new epoch, which the phone never gets
        assert!(
            run(
                &["add", da, "--title", "after", "--password", "secret2"],
                &pa
            )
            .ok
        );
        assert!(run(&["sync", da, db], &[]).ok);
        let on_phone = run(&["list", db], &pb);
        assert!(
            on_phone.out.contains("wifi"),
            "{}{}",
            on_phone.out,
            on_phone.err
        );
        assert!(!on_phone.out.contains("after"));
        // the laptop dropped the tables the phone would need to follow the revocation, so it sits at the table it had
        assert!(on_phone.err.contains("waiting"), "{}", on_phone.err);

        // what the phone writes in the old epoch comes back to the laptop as nothing
        assert!(
            run(
                &["add", db, "--title", "from the thief", "--password", "x"],
                &pb
            )
            .ok
        );
        assert!(run(&["sync", da, db], &[]).ok);
        let back = run(&["list", da], &pa);
        assert!(!back.out.contains("thief"), "{}", back.out);
        assert_eq!(
            count("entries"),
            2,
            "wifi and after, the thief entry is thrown away"
        );
        for d in [&a, &b] {
            std::fs::remove_dir_all(d).unwrap();
        }
    }

    #[test]
    fn a_new_password_opens_recovery_and_the_old_one_stops_and_the_commit_still_goes_through() {
        let a = dir("passwd");
        let da = a.to_str().unwrap();
        let pin = [("TACIT_PIN", PIN)];
        let init = run(
            &["init", da, "--no-confirm-recovery"],
            &[("TACIT_PIN", PIN), ("TACIT_PASSWORD", PASSWORD)],
        );
        let (k1, k2) = (key_words(&init.out, 1), key_words(&init.out, 2));
        assert!(run(&["add", da, "--title", "wifi", "--password", "one"], &pin).ok);
        let keys = |password: &'static str| {
            [
                ("TACIT_PASSWORD", password),
                ("TACIT_RECOVERY_1", k1.as_str()),
                ("TACIT_RECOVERY_2", k2.as_str()),
            ]
        };
        let new = "battery staple horse";
        let mut env = keys(PASSWORD).to_vec();
        env.push(("TACIT_NEW_PASSWORD", new));
        let changed = run(&["passwd", da], &[&env[..], &pin[..]].concat());
        assert!(changed.ok, "{}", changed.err);
        assert!(run(&["list", da], &pin).out.contains("wifi"));

        let recover = |password: &'static str| run(&["recover", da], &keys(password));
        assert!(!recover(PASSWORD).ok, "the old password still opens it");
        let ok = recover(new);
        assert!(ok.ok && ok.out.contains("wifi"), "{}", ok.err);

        // the device acked on that open, the commit then needs the new password and the keys
        assert!(
            !run(&["commit", da], &keys(PASSWORD)).ok,
            "the old password still signs"
        );
        let commit = run(&["commit", da], &keys(new));
        assert!(commit.ok, "{}{}", commit.out, commit.err);
        assert!(run(&["list", da], &pin).out.contains("wifi"));
        assert!(recover(new).ok);
        std::fs::remove_dir_all(&a).unwrap();
    }

    #[test]
    fn a_checkpoint_opens_without_a_rotation_and_the_commit_drops_what_a_delete_left() {
        let a = dir("checkpoint");
        let da = a.to_str().unwrap();
        let pin = [("TACIT_PIN", PIN)];
        let init = run(
            &["init", da, "--no-confirm-recovery"],
            &[("TACIT_PIN", PIN), ("TACIT_PASSWORD", PASSWORD)],
        );
        let ceremony = [
            ("TACIT_PIN", PIN),
            ("TACIT_PASSWORD", PASSWORD),
            ("TACIT_RECOVERY_1", &key_words(&init.out, 1)[..]),
            ("TACIT_RECOVERY_2", &key_words(&init.out, 2)[..]),
        ];
        assert!(run(&["add", da, "--title", "keep", "--password", "one"], &pin).ok);
        assert!(run(&["add", da, "--title", "gone", "--password", "two"], &pin).ok);
        assert!(run(&["rm", da, "gone"], &pin).ok);
        let files = |sub: &str| {
            std::fs::read_dir(a.join(sub))
                .map(|d| d.flatten().count())
                .unwrap_or(0)
        };
        let before = files("entries");
        let opened = run(&["checkpoint", da], &ceremony);
        assert!(opened.ok, "{}", opened.err);
        assert!(
            !run(&["commit", da], &ceremony).ok,
            "a commit before the device acked"
        );
        // the device acks when it opens, and that open keeps the deleted login's files
        assert!(run(&["list", da], &pin).out.contains("keep"));
        assert_eq!(files("entries"), before);
        // acked, so a second checkpoint over a newer write commits it in the same table and opens the next one
        assert!(
            run(
                &["add", da, "--title", "later", "--password", "three"],
                &pin
            )
            .ok
        );
        let before = files("entries");
        let again = run(&["checkpoint", da], &ceremony);
        assert!(
            again.out.contains("committed in the same table"),
            "{}{}",
            again.out,
            again.err
        );
        // the device takes the commit and acks the new one, and the next read still has it
        assert!(run(&["list", da], &pin).ok);
        let list = run(&["list", da], &pin);
        assert!(
            list.out.contains("keep") && list.out.contains("later") && !list.out.contains("gone"),
            "{}{}",
            list.out,
            list.err
        );
        assert!(
            files("entries") < before,
            "the deleted login's files went with the commit"
        );
        let commit = run(&["commit", da], &ceremony);
        assert!(commit.ok, "{}{}", commit.out, commit.err);
        // over nothing newer, a ready one is just committed
        assert!(run(&["checkpoint", da], &ceremony).ok);
        assert!(run(&["list", da], &pin).ok);
        let plain = run(&["checkpoint", da], &ceremony);
        assert!(
            plain.out.contains("no new one opens"),
            "{}{}",
            plain.out,
            plain.err
        );
        // a password change over a checkpoint every device acked commits it in the same table
        assert!(
            run(
                &["add", da, "--title", "fourth", "--password", "four"],
                &pin
            )
            .ok
        );
        assert!(run(&["checkpoint", da], &ceremony).ok);
        assert!(run(&["list", da], &pin).ok);
        let mut changing = ceremony.to_vec();
        changing.push(("TACIT_NEW_PASSWORD", "a new correct horse battery"));
        let passwd = run(&["passwd", da], &changing);
        assert!(
            passwd.out.contains("committed in the same table"),
            "{}{}",
            passwd.out,
            passwd.err
        );
        std::fs::remove_dir_all(&a).unwrap();
    }

    #[test]
    fn a_third_device_keeps_what_it_merged_from_a_phone_that_is_revoked_after() {
        let (a, b, c) = (dir("tri-a"), dir("tri-b"), dir("tri-c"));
        let (da, db, dc) = (
            a.to_str().unwrap(),
            b.to_str().unwrap(),
            c.to_str().unwrap(),
        );
        let init = run(
            &["init", da, "--no-confirm-recovery"],
            &[("TACIT_PIN", PIN), ("TACIT_PASSWORD", PASSWORD)],
        );
        let (k1, k2) = (key_words(&init.out, 1), key_words(&init.out, 2));
        let ceremony = |pin: &'static str, new: &'static str| {
            [
                ("TACIT_PIN", pin),
                ("TACIT_PASSWORD", PASSWORD),
                ("TACIT_RECOVERY_1", k1.as_str()),
                ("TACIT_RECOVERY_2", k2.as_str()),
                ("TACIT_NEW_PIN", new),
            ]
        };
        let (pa, pb, pc) = (
            [("TACIT_PIN", PIN)],
            [("TACIT_PIN", "1357")],
            [("TACIT_PIN", "9753")],
        );
        assert!(run(&["add", da, "--title", "wifi", "--password", "one"], &pa).ok);
        let phone = run(&["enroll", da, db], &ceremony(PIN, "1357"));
        let tablet = run(&["enroll", da, dc], &ceremony(PIN, "9753"));
        assert!(phone.ok && tablet.ok, "{}{}", phone.err, tablet.err);
        let id: String = phone
            .out
            .split("enrolled device ")
            .nth(1)
            .unwrap()
            .chars()
            .take(8)
            .collect();

        // the phone edits and only the tablet hears about it
        assert!(run(&["edit", db, "wifi", "--password", "from the phone"], &pb).ok);
        assert!(run(&["sync", db, dc], &[]).ok);
        let first = run(&["get", dc, "wifi", "--show"], &pc);
        assert!(
            first.out.contains("from the phone"),
            "{}{}",
            first.out,
            first.err
        );

        // the laptop never saw it, and revokes the phone. the tablet hears about the revocation after
        assert!(run(&["revoke", da, &id], &ceremony(PIN, "")).ok);
        assert!(run(&["sync", da, dc], &[]).ok);
        let got = run(&["get", dc, "wifi", "--show"], &pc);
        assert!(got.out.contains("from the phone"), "{}{}", got.out, got.err);

        // the tablet re-sealed what it had merged, so the laptop gets it too, and the commit goes through
        for _ in 0..2 {
            assert!(run(&["sync", da, dc], &[]).ok);
            assert!(run(&["list", da], &pa).ok);
            assert!(run(&["list", dc], &pc).ok);
        }
        let commit = run(&["commit", da], &ceremony(PIN, ""));
        assert!(commit.ok, "{}{}", commit.out, commit.err);
        assert!(run(&["sync", da, dc], &[]).ok);
        for (dir, pin) in [(da, &pa), (dc, &pc)] {
            let g = run(&["get", dir, "wifi", "--show"], pin);
            assert!(
                g.out.contains("from the phone"),
                "{dir}: {}{}",
                g.out,
                g.err
            );
        }
        for d in [&a, &b, &c] {
            std::fs::remove_dir_all(d).unwrap();
        }
    }

    #[test]
    fn a_device_restored_from_a_backup_that_writes_again_keeps_both_logins_and_says_so() {
        let (a, b, snap) = (dir("rest-a"), dir("rest-b"), dir("rest-snap"));
        let (da, db) = (a.to_str().unwrap(), b.to_str().unwrap());
        let init = run(
            &["init", da, "--no-confirm-recovery"],
            &[("TACIT_PIN", PIN), ("TACIT_PASSWORD", PASSWORD)],
        );
        let (k1, k2) = (key_words(&init.out, 1), key_words(&init.out, 2));
        let (pa, pb) = ([("TACIT_PIN", PIN)], [("TACIT_PIN", "1357")]);
        let enrolled = run(
            &["enroll", da, db],
            &[
                ("TACIT_PIN", PIN),
                ("TACIT_PASSWORD", PASSWORD),
                ("TACIT_RECOVERY_1", k1.as_str()),
                ("TACIT_RECOVERY_2", k2.as_str()),
                ("TACIT_NEW_PIN", "1357"),
            ],
        );
        assert!(enrolled.ok, "{}", enrolled.err);
        copy_dir(&b, &snap);
        assert!(run(&["add", db, "--title", "one", "--password", "x"], &pb).ok);
        assert!(run(&["sync", da, db], &[]).ok);

        // b goes back to the backup and writes before it has seen what it wrote since
        std::fs::remove_dir_all(&b).unwrap();
        copy_dir(&snap, &b);
        assert!(run(&["add", db, "--title", "two", "--password", "y"], &pb).ok);
        assert!(run(&["sync", da, db], &[]).ok);
        for (dir, pin) in [(da, &pa), (db, &pb)] {
            let l = run(&["list", dir], pin);
            assert!(
                l.out.contains("one") && l.out.contains("two"),
                "{}{}",
                l.out,
                l.err
            );
            assert!(l.err.contains("restore from backup"), "{}", l.err);
        }
        for d in [&a, &b, &snap] {
            std::fs::remove_dir_all(d).unwrap();
        }
    }

    #[test]
    fn a_carrier_that_plants_symlinks_cant_make_a_device_delete_or_overwrite_its_own_files() {
        use std::os::unix::fs::symlink;
        let a = dir("links");
        let da = a.to_str().unwrap();
        let pin = [("TACIT_PIN", PIN)];
        run(
            &["init", da, "--no-confirm-recovery"],
            &[("TACIT_PIN", PIN), ("TACIT_PASSWORD", PASSWORD)],
        );
        assert!(run(&["add", da, "--title", "x", "--password", "y"], &pin).ok);
        let key = std::fs::read(a.join("local").join("device.key")).unwrap();
        // a directory link into local/, and a temp name linked to the device key
        let hash = "0".repeat(64);
        std::fs::create_dir_all(a.join("sigs")).unwrap();
        symlink(a.join("local"), a.join("manifests")).unwrap();
        symlink(a.join("local"), a.join("sigs").join(&hash)).unwrap();
        std::fs::create_dir_all(a.join("tables")).unwrap();
        symlink(
            a.join("local").join("device.key"),
            a.join("tables").join(format!("{hash}.tmp")),
        )
        .unwrap();
        for _ in 0..2 {
            let l = run(&["list", da], &pin);
            assert!(l.ok && l.out.contains("x"), "{}{}", l.out, l.err);
        }
        assert_eq!(
            std::fs::read(a.join("local").join("device.key")).unwrap(),
            key
        );
        assert!(a.join("local").join("vault").exists() || a.join("local").join("anchor").exists());
        std::fs::remove_dir_all(&a).unwrap();
    }

    #[test]
    fn a_planted_directory_link_is_never_written_through() {
        use std::os::unix::fs::symlink;
        let a = dir("writelink");
        let da = a.to_str().unwrap();
        run(
            &["init", da, "--no-confirm-recovery"],
            &[("TACIT_PIN", PIN), ("TACIT_PASSWORD", PASSWORD)],
        );
        let elsewhere = dir("writelink-out");
        std::fs::create_dir_all(&elsewhere).unwrap();
        assert!(!a.join("entries").exists());
        symlink(&elsewhere, a.join("entries")).unwrap();
        let r = run(
            &["add", da, "--title", "x", "--password", "y"],
            &[("TACIT_PIN", PIN)],
        );
        assert!(!r.ok);
        assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
        std::fs::remove_dir_all(&a).unwrap();
        std::fs::remove_dir_all(&elsewhere).unwrap();
    }

    #[test]
    fn junk_and_damaged_files_in_the_synced_folders_are_skipped_and_never_stop_an_open() {
        let a = dir("junk");
        let da = a.to_str().unwrap();
        let pin = [("TACIT_PIN", PIN)];
        run(
            &["init", da, "--no-confirm-recovery"],
            &[("TACIT_PIN", PIN), ("TACIT_PASSWORD", PASSWORD)],
        );
        assert!(run(&["add", da, "--title", "x", "--password", "y"], &pin).ok);
        // a file named by the hash of its own bytes, so only the decoding can refuse it
        let named = |bytes: &[u8]| {
            use std::io::Write;
            let mut c = std::process::Command::new("sha256sum")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            c.stdin.take().unwrap().write_all(bytes).unwrap();
            let out = c.wait_with_output().unwrap();
            String::from_utf8(out.stdout).unwrap()[..64].to_string()
        };
        let junk_name = named(b"junk");
        for sub in ["tables", "entries/x", "summaries/x", "seals/x", "sigs/x"] {
            std::fs::create_dir_all(a.join(sub)).unwrap();
            std::fs::write(a.join(sub).join(&junk_name), b"junk").unwrap();
        }
        std::fs::write(a.join("entries").join("notadir"), b"x").unwrap();
        // a real entry with one signature byte flipped, under its own hash
        let real = std::fs::read_dir(a.join("entries"))
            .unwrap()
            .flatten()
            .find(|d| d.path().is_dir() && d.file_name() != "x")
            .unwrap()
            .path();
        let file = std::fs::read_dir(&real)
            .unwrap()
            .flatten()
            .next()
            .unwrap()
            .path();
        let mut bytes = std::fs::read(&file).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(real.join(named(&bytes)), &bytes).unwrap();
        for _ in 0..2 {
            let l = run(&["list", da], &pin);
            assert!(l.ok && l.out.contains("x"), "{}{}", l.out, l.err);
        }
        assert!(run(&["add", da, "--title", "after", "--password", "z"], &pin).ok);
        assert!(run(&["list", da], &pin).out.contains("after"));
        std::fs::remove_dir_all(&a).unwrap();
    }

    #[test]
    fn a_table_branch_from_before_the_last_checkpoint_is_dropped_and_shown() {
        let (a, b, snap, c) = (
            dir("drop-a"),
            dir("drop-b"),
            dir("drop-snap"),
            dir("drop-c"),
        );
        let (da, db, dc) = (
            a.to_str().unwrap(),
            b.to_str().unwrap(),
            c.to_str().unwrap(),
        );
        let init = run(
            &["init", da, "--no-confirm-recovery"],
            &[("TACIT_PIN", PIN), ("TACIT_PASSWORD", PASSWORD)],
        );
        let (k1, k2) = (key_words(&init.out, 1), key_words(&init.out, 2));
        let ceremony = |pin: &'static str, new: &'static str| {
            [
                ("TACIT_PIN", pin),
                ("TACIT_PASSWORD", PASSWORD),
                ("TACIT_RECOVERY_1", k1.as_str()),
                ("TACIT_RECOVERY_2", k2.as_str()),
                ("TACIT_NEW_PIN", new),
            ]
        };
        let (pa, pb) = ([("TACIT_PIN", PIN)], [("TACIT_PIN", "1357")]);
        assert!(run(&["add", da, "--title", "x", "--password", "y"], &pa).ok);
        assert!(run(&["enroll", da, db], &ceremony(PIN, "1357")).ok);
        copy_dir(&a, &snap);

        // the main line opens and commits a checkpoint that both devices ack
        assert!(run(&["checkpoint", da], &ceremony(PIN, "")).ok);
        for _ in 0..2 {
            assert!(run(&["sync", da, db], &[]).ok);
            assert!(run(&["list", da], &pa).ok);
            assert!(run(&["list", db], &pb).ok);
        }
        let commit = run(&["commit", da], &ceremony(PIN, ""));
        assert!(commit.ok, "{}{}", commit.out, commit.err);
        for _ in 0..2 {
            assert!(run(&["sync", da, db], &[]).ok);
            assert!(run(&["list", da], &pa).ok);
            assert!(run(&["list", db], &pb).ok);
        }

        // a table made on the old copy, from before the checkpoint, reaches the main line afterwards
        assert!(
            run(
                &["enroll", &snap.to_string_lossy(), dc],
                &ceremony(PIN, "9753")
            )
            .ok
        );
        assert!(run(&["sync", da, dc], &[]).ok);
        let shown = run(&["list", da], &pa);
        assert!(shown.ok, "{}", shown.err);
        assert!(
            shown.err.contains("before the last checkpoint was dropped"),
            "{}",
            shown.err
        );
        for d in [&a, &b, &snap, &c] {
            std::fs::remove_dir_all(d).unwrap();
        }
    }

    #[test]
    fn an_empty_pin_or_password_makes_no_vault() {
        for (pin, password) in [("", PASSWORD), (PIN, "")] {
            let d = dir("empty");
            let r = run(
                &["init", d.to_str().unwrap(), "--no-confirm-recovery"],
                &[("TACIT_PIN", pin), ("TACIT_PASSWORD", password)],
            );
            assert!(!r.ok && r.err.contains("can't be empty"), "{}", r.err);
            assert!(!d.exists());
        }
    }

    #[test]
    fn a_directory_with_something_in_it_is_left_alone() {
        let d = dir("occupied");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("mine"), b"keep").unwrap();
        let r = run(
            &["init", d.to_str().unwrap(), "--no-confirm-recovery"],
            &[("TACIT_PIN", PIN), ("TACIT_PASSWORD", PASSWORD)],
        );
        assert!(!r.ok);
        assert_eq!(std::fs::read(d.join("mine")).unwrap(), b"keep");
        std::fs::remove_dir_all(&d).unwrap();
    }

    // the device secret sealed to a (software) TPM: no key file, the PIN only goes to the TPM, which counts wrong ones
    #[cfg(feature = "tpm")]
    #[test]
    fn a_device_sealed_to_a_tpm_opens_with_its_pin_and_the_tpm_counts_wrong_ones() {
        let Some(t) = super::swtpm::swtpm() else {
            return;
        };
        let tcti = format!("swtpm:host=127.0.0.1,port={}", t.port);
        let d = dir("tpm");
        let dir = d.to_str().unwrap();
        let tpm = ("TACIT_TPM", tcti.as_str());
        // swtpm starts with no lockout password
        let short = run(
            &["init", dir, "--no-confirm-recovery"],
            &[tpm, ("TACIT_PIN", PIN), ("TACIT_PASSWORD", PASSWORD)],
        );
        assert!(
            !short.ok && short.err.contains("like a password"),
            "{}",
            short.err
        );
        let long = "a long tpm pin";
        let init = run(
            &["init", dir, "--no-confirm-recovery"],
            &[tpm, ("TACIT_PIN", long), ("TACIT_PASSWORD", PASSWORD)],
        );
        assert!(init.ok, "{}", init.err);
        assert!(d.join("local/device.tpm").exists() && !d.join("local/device.key").exists());

        let pin = [tpm, ("TACIT_PIN", long)];
        let add = run(
            &["add", dir, "--title", "bank", "--password", "hunter2"],
            &pin,
        );
        assert!(add.ok, "{}", add.err);
        let get = run(&["get", dir, "bank", "--show"], &pin);
        assert!(get.out.contains("hunter2"), "{}{}", get.out, get.err);

        let wrong = run(&["list", dir], &[tpm, ("TACIT_PIN", "1111")]);
        assert!(!wrong.ok && wrong.err.contains("counted"), "{}", wrong.err);
        // without its TPM, the directory alone opens nothing
        let elsewhere = run(
            &["list", dir],
            &[
                ("TACIT_TPM", "swtpm:host=127.0.0.1,port=1"),
                ("TACIT_PIN", long),
            ],
        );
        assert!(!elsewhere.ok);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
