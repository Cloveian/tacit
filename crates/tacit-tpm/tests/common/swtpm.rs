// a throwaway swtpm for the tacit-tpm and tacitctl tests, included by path
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

pub struct Swtpm {
    child: Child,
    dir: PathBuf,
    pub port: u16,
}

impl Drop for Swtpm {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

// one start at a time, or two tests pick the same pair and the loser sees the winner listening and shares its TPM (and its state dir)
static STARTING: Mutex<()> = Mutex::new(());

// None only when swtpm isn't installed
pub fn swtpm() -> Option<Swtpm> {
    let _one = STARTING.lock().unwrap_or_else(|e| e.into_inner());
    // something outside this process can still take the pair first, then swtpm exits and the next pair is tried
    for _ in 0..10 {
        let mut s = start()?;
        if s.listening() {
            return Some(s);
        }
    }
    // a skip here would pass every test
    panic!("swtpm never listened");
}

fn start() -> Option<Swtpm> {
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
        .arg("--pid")
        .arg(format!("file={}", dir.join("pid").display()))
        .arg("--server")
        .arg(format!("type=tcp,port={port},bindaddr=127.0.0.1"))
        .arg("--ctrl")
        .arg(format!("type=tcp,port={},bindaddr=127.0.0.1", port + 1))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    match child {
        Ok(child) => Some(Swtpm { child, dir, port }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("swtpm isn't installed, skipped");
            let _ = std::fs::remove_dir_all(&dir);
            None
        }
        Err(e) => panic!("swtpm didn't start: {e}"),
    }
}

impl Swtpm {
    // its pid file, written once both chanels listen. a port answering can be someone else's while swtpm is on its way out
    fn listening(&mut self) -> bool {
        let pid = self.child.id().to_string();
        for _ in 0..50 {
            if !matches!(self.child.try_wait(), Ok(None)) {
                return false;
            }
            if std::fs::read_to_string(self.dir.join("pid")).is_ok_and(|s| s.trim() == pid) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }
}
