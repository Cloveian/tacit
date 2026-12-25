// the real tacitd binary on a temp vault, talked to over its socket the way tacitctl does, with a pinentry that answers 1234
#[cfg(test)]
mod socket {
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use ciborium::value::Value;
    use tacit_core::cbor;

    const WAIT: Duration = Duration::from_secs(10);

    struct Daemon(Child);

    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    impl Daemon {
        fn running(&mut self) -> bool {
            matches!(self.0.try_wait(), Ok(None))
        }
    }

    fn text(s: &str) -> Value {
        Value::Text(s.into())
    }

    fn call(s: &mut UnixStream, op: &str, mut args: Vec<(Value, Value)>) -> Vec<(Value, Value)> {
        args.push((text("op"), text(op)));
        tacitd::wire::write(s, &Value::Map(args)).unwrap();
        let body = tacitd::wire::read(s).unwrap().unwrap();
        cbor::decode(&body).unwrap().into_map().unwrap()
    }

    fn field<'a>(m: &'a [(Value, Value)], name: &str) -> &'a Value {
        &m.iter().find(|(k, _)| k.as_text() == Some(name)).unwrap().1
    }

    // everything per user points into run. no system bus there either, so gdbus quits like on CI and isn't left behind after the kill
    fn tacitd(root: &Path, run: &Path) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_tacitd"));
        c.arg(root)
            .env("XDG_RUNTIME_DIR", run)
            .env("TACIT_PINENTRY", run.join("pinentry"))
            .env("TACIT_UHID", run.join("no-uhid.sock"))
            .env(
                "DBUS_SYSTEM_BUS_ADDRESS",
                format!("unix:path={}", run.join("no-bus").display()),
            )
            .env_remove("TACIT_TPM")
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        c
    }

    fn start(root: &Path, run: &Path) -> Daemon {
        let pinentry = run.join("pinentry");
        std::fs::write(
            &pinentry,
            "#!/bin/sh\necho 'OK ready'\nwhile read cmd rest; do case $cmd in\n\
             GETPIN) echo 'D 1234'; echo OK;;\nBYE) exit 0;;\n*) echo OK;;\nesac; done\n",
        )
        .unwrap();
        std::fs::set_permissions(&pinentry, std::fs::Permissions::from_mode(0o755)).unwrap();
        Daemon(tacitd(root, run).spawn().unwrap())
    }

    fn connect(d: &mut Daemon, run: &Path) -> UnixStream {
        let at = run.join("tacit").join("tacitd.sock");
        let until = Instant::now() + WAIT;
        loop {
            if let Ok(s) = UnixStream::connect(&at) {
                return s;
            }
            assert!(d.running(), "tacitd exited before it listened");
            assert!(Instant::now() < until, "tacitd never listened");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    fn the_socket_serves_a_login_logs_it_and_a_second_tacitd_is_refused() {
        let base: PathBuf =
            std::env::temp_dir().join(format!("tacitd-socket-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (root, run) = (base.join("vault"), base.join("run"));
        std::fs::create_dir_all(&run).unwrap();
        let (vault, made) = tacitd::make_vault(&root, b"1234", b"password", None).unwrap();
        tacitd::write_vault(&root, &vault, &made).unwrap();
        let mut d = start(&root, &run);
        let mut s = connect(&mut d, &run);

        // the index slot opened it at start, so the list is open with no PIN
        let st = call(&mut s, "status", vec![]);
        assert_eq!(field(&st, "locked"), &Value::Bool(false));
        let fields = Value::Map(vec![
            (text("title"), text("bank")),
            (text("password"), text("hunter2")),
        ]);
        let added = call(&mut s, "add", vec![(text("fields"), fields)]);
        assert_eq!(field(&added, "ok"), &Value::Bool(true), "{added:?}");
        let got = call(&mut s, "get", vec![(text("name"), text("bank"))]);
        let f = field(&got, "fields").as_map().unwrap();
        assert_eq!(field(f, "password"), &text("hunter2"));
        let log = call(&mut s, "log", vec![]);
        let asked: Vec<_> = field(&log, "lines")
            .as_array()
            .unwrap()
            .iter()
            .map(|l| field(l.as_map().unwrap(), "request").as_text().unwrap())
            .collect();
        assert_eq!(asked, ["add", "get"]);

        // one tacitd per user, a second one on another folder is refused and the first keeps the socket
        // only local/vault, all the ids and the folder lock read before the socket
        let root2 = base.join("vault2");
        std::fs::create_dir_all(root2.join("local")).unwrap();
        std::fs::copy(root.join("local/vault"), root2.join("local/vault")).unwrap();
        let mut other = Daemon(tacitd(&root2, &run).stderr(Stdio::piped()).spawn().unwrap());
        let until = Instant::now() + WAIT;
        while other.running() {
            assert!(Instant::now() < until, "the second tacitd is still running");
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(!other.0.wait().unwrap().success());
        let mut err = String::new();
        let mut said = other.0.stderr.take().unwrap();
        said.read_to_string(&mut err).unwrap();
        assert!(err.contains("already running"), "{err}");
        let mut fresh = connect(&mut d, &run);
        assert_eq!(
            field(&call(&mut fresh, "status", vec![]), "ok"),
            &Value::Bool(true)
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn an_export_too_big_for_one_message_comes_back_whole() {
        use tacit_core::keys::KeyKind;
        let base: PathBuf =
            std::env::temp_dir().join(format!("tacitd-parts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (root, run) = (base.join("vault"), base.join("run"));
        std::fs::create_dir_all(&run).unwrap();
        let (vault, made) = tacitd::make_vault(&root, b"1234", b"password", None).unwrap();
        tacitd::write_vault(&root, &vault, &made).unwrap();
        // 1200 items of about 1 KB, past one message's 1 MiB
        {
            let mut o = tacitd::opening::open_pin(&root, b"1234").unwrap();
            let notes = "n".repeat(1000);
            for i in 0..1200u16 {
                let title = format!("site {i}");
                let fields: [(&str, KeyKind, &[u8]); 2] = [
                    ("title", KeyKind::Index, title.as_bytes()),
                    ("notes", KeyKind::Session, notes.as_bytes()),
                ];
                let mut id = [0u8; 16];
                id[..2].copy_from_slice(&i.to_be_bytes());
                let e = o.vault.put(id, &fields, &mut tacitd::rng::SysRng).unwrap();
                tacitd::opening::save(&o, &e).unwrap();
            }
        }
        let mut d = start(&root, &run);
        let mut s = connect(&mut d, &run);
        let printed = made
            .printed
            .iter()
            .map(|k| Value::Bytes(k.expose().to_vec()))
            .collect();
        let req = Value::Map(vec![
            (text("op"), text("export")),
            (text("password"), text("password")),
            (text("printed"), Value::Array(printed)),
        ]);
        tacitd::wire::write(&mut s, &req).unwrap();
        let reply = tacitd::wire::read_reply(&mut s).unwrap().unwrap();
        let m = reply.into_map().unwrap();
        assert_eq!(
            field(&m, "ok"),
            &Value::Bool(true),
            "{:?}",
            field(&m, "err")
        );
        assert_eq!(field(&m, "items").as_array().unwrap().len(), 1200);
        // and the connection is still good for the next request
        assert_eq!(
            field(&call(&mut s, "status", vec![]), "ok"),
            &Value::Bool(true)
        );
        drop(d);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_pause_hands_the_folder_over_till_its_connection_closes() {
        let base: PathBuf =
            std::env::temp_dir().join(format!("tacitd-pause-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (root, run) = (base.join("vault"), base.join("run"));
        std::fs::create_dir_all(&run).unwrap();
        let (vault, made) = tacitd::make_vault(&root, b"1234", b"password", None).unwrap();
        tacitd::write_vault(&root, &vault, &made).unwrap();
        let mut d = start(&root, &run);
        let mut admin = connect(&mut d, &run);
        assert_eq!(
            field(&call(&mut admin, "pause", vec![]), "ok"),
            &Value::Bool(true)
        );
        // the folder's lock is free for the admin command, and everyone else is told
        drop(tacitd::device::hold(&root).unwrap());
        let mut other = connect(&mut d, &run);
        assert_eq!(
            field(&call(&mut other, "status", vec![]), "paused"),
            &Value::Bool(true)
        );
        assert_eq!(
            field(&call(&mut other, "list", vec![]), "ok"),
            &Value::Bool(false)
        );
        assert_eq!(
            field(&call(&mut other, "pause", vec![]), "ok"),
            &Value::Bool(false)
        );
        // and the pausing connection is good for nothing else
        assert_eq!(
            field(&call(&mut admin, "list", vec![]), "ok"),
            &Value::Bool(false)
        );
        drop(admin);
        let until = Instant::now() + WAIT;
        while field(&call(&mut other, "status", vec![]), "paused") == &Value::Bool(true) {
            assert!(Instant::now() < until, "tacitd never took the folder back");
            std::thread::sleep(Duration::from_millis(50));
        }
        // back, and the index slot opened the list again
        let list = call(&mut other, "list", vec![]);
        assert_eq!(field(&list, "ok"), &Value::Bool(true), "{list:?}");
        assert!(tacitd::device::hold(&root).is_err());

        // a pause from a client that's gone before the answer
        let mut gone = connect(&mut d, &run);
        let req = Value::Map(vec![(text("op"), text("pause"))]);
        tacitd::wire::write(&mut gone, &req).unwrap();
        drop(gone);
        // log is refused while paused, so two pauses in it means the second one's over too
        let until = Instant::now() + WAIT;
        loop {
            let log = call(&mut other, "log", vec![]);
            let pauses = field(&log, "ok") == &Value::Bool(true)
                && field(&log, "lines")
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|l| field(l.as_map().unwrap(), "request") == &text("pause"))
                    .count()
                    == 2;
            if pauses {
                break;
            }
            assert!(Instant::now() < until, "tacitd stayed paused");
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(d.running());
        assert!(tacitd::device::hold(&root).is_err());
        drop(d);
        let _ = std::fs::remove_dir_all(&base);
    }
}
