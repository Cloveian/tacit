// against a fresh swtpm each, so the lockout can be tripped. skipped where swtpm isn't installed
#[cfg(test)]
mod swtpm {
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};
    use std::time::Duration;

    use tacit_tpm::{Error, Tpm};

    struct Swtpm {
        child: Child,
        dir: PathBuf,
        port: u16,
    }

    impl Drop for Swtpm {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn swtpm() -> Option<Swtpm> {
        // the swtpm tcti finds the control channel on the next port up
        let port = (0..20)
            .find_map(|_| {
                let l = TcpListener::bind("127.0.0.1:0").ok()?;
                let p = l.local_addr().ok()?.port();
                TcpListener::bind(("127.0.0.1", p.checked_add(1)?))
                    .ok()
                    .map(|_| p)
            })
            .expect("no two free ports in a row");
        let dir = std::env::temp_dir().join(format!("tacit-tpm-{}-{port}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let child = Command::new("swtpm")
            .args(["socket", "--tpm2", "--flags", "not-need-init,startup-clear"])
            .arg("--tpmstate")
            .arg(format!("dir={}", dir.display()))
            .arg("--server")
            .arg(format!("type=tcp,port={port},bindaddr=127.0.0.1"))
            .arg("--ctrl")
            .arg(format!("type=tcp,port={},bindaddr=127.0.0.1", port + 1))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        let child = match child {
            Ok(child) => child,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("swtpm isn't installed, skipped");
                let _ = std::fs::remove_dir_all(&dir);
                return None;
            }
            Err(e) => panic!("swtpm didn't start: {e}"),
        };
        let s = Swtpm { child, dir, port };
        for _ in 0..50 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return Some(s);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        // a skip here would pass every test
        panic!("swtpm never listened on {port}");
    }

    fn open(s: &Swtpm) -> Tpm {
        Tpm::open(&format!("swtpm:host=127.0.0.1,port={}", s.port)).unwrap()
    }

    #[test]
    fn the_right_pin_unseals_and_a_wrong_one_counts() {
        let Some(s) = swtpm() else { return };
        let mut tpm = open(&s);
        let sealed = tpm.seal(&[7; 32], b"2468").unwrap();
        assert_eq!(*tpm.unseal(&sealed, b"2468").unwrap(), vec![7; 32]);
        assert_eq!(tpm.lockout().unwrap().counter, 0);
        assert!(matches!(tpm.unseal(&sealed, b"1111"), Err(Error::WrongPin)));
        assert_eq!(tpm.lockout().unwrap().counter, 1);
    }

    #[test]
    fn past_the_maximum_even_the_right_pin_fails() {
        let Some(s) = swtpm() else { return };
        let mut tpm = open(&s);
        let sealed = tpm.seal(b"device key", b"2468").unwrap();
        let max = tpm.lockout().unwrap().max_tries;
        for _ in 0..max {
            assert!(matches!(tpm.unseal(&sealed, b"0000"), Err(Error::WrongPin)));
        }
        let l = tpm.lockout().unwrap();
        assert!(l.in_lockout && !l.auth_set, "{l:?}");
        assert!(matches!(tpm.unseal(&sealed, b"2468"), Err(Error::Lockout)));
    }

    #[test]
    fn a_different_primary_is_refused_before_the_pin_goes_anywhere() {
        let Some(s) = swtpm() else { return };
        let mut tpm = open(&s);
        let mut sealed = tpm.seal(b"device key", b"2468").unwrap();
        sealed.primary[5] ^= 1;
        assert!(matches!(
            tpm.unseal(&sealed, b"2468"),
            Err(Error::OtherPrimary)
        ));
        assert_eq!(tpm.lockout().unwrap().counter, 0);
    }

    // swtpm has 3 object slots and no resource manager, so one left loaded per try would fill them
    #[test]
    fn a_pin_too_long_leaves_nothing_loaded() {
        let Some(s) = swtpm() else { return };
        let mut tpm = open(&s);
        let sealed = tpm.seal(b"device key", b"2468").unwrap();
        for _ in 0..4 {
            assert!(matches!(
                tpm.unseal(&sealed, &[b'1'; 65]),
                Err(Error::Tpm(_))
            ));
        }
        assert_eq!(&*tpm.unseal(&sealed, b"2468").unwrap(), b"device key");
    }

    #[test]
    fn a_sealed_object_from_another_tpm_doesnt_open() {
        let (Some(a), Some(b)) = (swtpm(), swtpm()) else {
            return;
        };
        let sealed = open(&a).seal(b"device key", b"2468").unwrap();
        assert!(matches!(
            open(&b).unseal(&sealed, b"2468"),
            Err(Error::OtherPrimary)
        ));
    }

    // a relay in front of swtpm (command channel and control channel, on two ports in a row like swtpm's) that keeps everything sent either way
    fn tap(to: u16) -> (u16, std::sync::Arc<std::sync::Mutex<Vec<u8>>>) {
        use std::io::{Read, Write};
        use std::sync::{Arc, Mutex};
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (front, back) = loop {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let p = l.local_addr().unwrap().port();
            if let Ok(l2) = TcpListener::bind(("127.0.0.1", p + 1)) {
                break (p, [(l, to), (l2, to + 1)]);
            }
        };
        for (listener, port) in back {
            let seen = seen.clone();
            std::thread::spawn(move || {
                for client in listener.incoming().flatten() {
                    let server = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
                    for (mut from, mut to) in [
                        (client.try_clone().unwrap(), server.try_clone().unwrap()),
                        (server, client),
                    ] {
                        let seen = seen.clone();
                        std::thread::spawn(move || {
                            let mut buf = [0; 4096];
                            while let Ok(n) = from.read(&mut buf) {
                                if n == 0 || to.write_all(&buf[..n]).is_err() {
                                    break;
                                }
                                seen.lock().unwrap().extend_from_slice(&buf[..n]);
                            }
                            // the close passed on too, or swtpm keeps its one control connection busy
                            let _ = to.shutdown(std::net::Shutdown::Write);
                        });
                    }
                }
            });
        }
        (front, seen)
    }

    #[test]
    fn what_crosses_the_bus_has_a_salted_session_and_neither_the_pin_nor_the_secret() {
        let Some(s) = swtpm() else { return };
        let (port, seen) = tap(s.port);
        let mut tpm = Tpm::open(&format!("swtpm:host=127.0.0.1,port={port}")).unwrap();
        let secret = b"a secret that must not be seen on the bus";
        let sealed = tpm.seal(secret, b"pin-on-the-wire").unwrap();
        assert_eq!(&*tpm.unseal(&sealed, b"pin-on-the-wire").unwrap(), secret);
        drop(tpm);
        std::thread::sleep(Duration::from_millis(50));
        let bus = seen.lock().unwrap().clone();
        let has = |needle: &[u8]| bus.windows(needle.len()).any(|w| w == needle);
        assert!(!has(secret) && !has(b"pin-on-the-wire"));
        // every StartAuthSession carries an encrypted salt: header, tpmKey, bind, nonceCaller, then encryptedSalt's size
        let starts: Vec<usize> = bus
            .windows(10)
            .enumerate()
            .filter(|(_, w)| w[..2] == [0x80, 0x01] && w[6..] == [0, 0, 0x01, 0x76])
            .map(|(i, _)| i)
            .collect();
        // one for the seal, one for the unseal, and no other
        assert_eq!(starts.len(), 2);
        for i in starts {
            let nonce = u16::from_be_bytes([bus[i + 18], bus[i + 19]]) as usize;
            let salt = u16::from_be_bytes([bus[i + 20 + nonce], bus[i + 21 + nonce]]);
            assert!(salt > 0, "an unsalted session");
        }
    }

    // the machine's own TPM, the right PIN only so nothing counts against its lockout. cargo test -p tacit-tpm -- --ignored, with access to /dev/tpmrm0
    #[test]
    #[ignore]
    fn this_machines_tpm_seals_and_unseals_with_the_right_pin() {
        let mut tpm = Tpm::open("device:/dev/tpmrm0").unwrap();
        let before = tpm.lockout().unwrap();
        let sealed = tpm.seal(b"device key", b"8642").unwrap();
        assert_eq!(&*tpm.unseal(&sealed, b"8642").unwrap(), b"device key");
        assert_eq!(tpm.lockout().unwrap().counter, before.counter);
        eprintln!("{before:?}");
    }
}
