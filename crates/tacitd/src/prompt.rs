// asking you: pinentry over Assuan (tacitd.md, Prompts), behind a trait so the tests answer for you
use std::io::{Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use zeroize::Zeroizing;

// Assuan's longest line
const ASSUAN_LINE: usize = 1000;

pub enum Said<T> {
    Yes(T),
    No,
    // the browser sent CANCEL while the prompt was up
    Cancelled,
}

pub trait Prompter {
    fn pin(&mut self, desc: &str, error: Option<&str>) -> Said<Zeroizing<String>>;
    fn confirm(&mut self, desc: &str) -> Said<()>;
}

// a CANCEL from the link thread, for one CTAP request: kills its pinentry if one is up and its later prompts don't open.
// numbered so a cancel that comes late, or one for a request still queued behind a socket request, never hits anything else
#[derive(Clone, Default)]
pub struct Cancel(Arc<Mutex<CancelState>>);

#[derive(Default)]
struct CancelState {
    // CTAP requests count from 1, 0 is none or a socket request
    numbered: u64,
    running: u64,
    cancelled: u64,
    child: Option<Child>,
    // between close_prompt and lock_done
    locked: bool,
}

impl Cancel {
    fn state(&self) -> MutexGuard<'_, CancelState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    // a number for a CTAP request that just came in
    pub fn number(&self) -> u64 {
        let mut st = self.state();
        st.numbered += 1;
        st.numbered
    }

    // what the main thread is answering, 0 for a socket request
    pub fn running(&self, request: u64) {
        self.state().running = request;
    }

    pub fn cancel(&self, request: u64) {
        let mut st = self.state();
        st.cancelled = request;
        if st.running != request {
            return;
        }
        if let Some(c) = st.child.as_mut() {
            let _ = c.kill();
        }
    }

    // screen lock or sleep. the pinentry that's up goes and none opens till lock_done, so a click can't be answered after the lock with the old session. its request ends as a no
    pub fn close_prompt(&self) {
        let mut st = self.state();
        st.locked = true;
        if let Some(c) = st.child.as_mut() {
            let _ = c.kill();
        }
    }

    // the session is gone for that lock, prompts open again
    pub fn lock_done(&self) {
        self.state().locked = false;
    }

    fn is_locked(&self) -> bool {
        self.state().locked
    }

    // a pinentry is up for this request, and not for one it waits behind
    pub fn prompting(&self, request: u64) -> bool {
        let st = self.state();
        st.child.is_some() && st.running == request
    }

    fn is_cancelled(&self) -> bool {
        let st = self.state();
        st.running != 0 && st.running == st.cancelled
    }

    fn hold(&self, child: Child) -> bool {
        self.state().child = Some(child);
        self.is_cancelled()
    }

    fn release(&self) {
        let mut st = self.state();
        if let Some(mut c) = st.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

pub struct Pinentry {
    pub program: String,
    pub cancel: Cancel,
}

impl Pinentry {
    pub fn from_env(cancel: Cancel) -> Pinentry {
        Pinentry {
            program: std::env::var("TACIT_PINENTRY").unwrap_or_else(|_| "pinentry".into()),
            cancel,
        }
    }

    // one pinentry per prompt, gone when the answer is in. a pinentry that fails counts as no
    fn ask(&mut self, setup: &[String], command: &str) -> Said<Option<Zeroizing<String>>> {
        if self.cancel.is_cancelled() {
            return Said::Cancelled;
        }
        if self.cancel.is_locked() {
            return Said::No;
        }
        let spawn = || {
            let mut cmd = Command::new(&self.program);
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            crate::ends_with_tacitd(&mut cmd).spawn()
        };
        // text file busy = program open for writing somewhere (in the tests, a fork from another thread while a fake is written). gone in a moment, so ~100 ms of tries
        let mut got = spawn();
        for _ in 0..5 {
            match &got {
                Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    if self.cancel.is_cancelled() {
                        return Said::Cancelled;
                    }
                    got = spawn();
                }
                _ => break,
            }
        }
        let Ok(mut child) = got else {
            eprintln!("tacitd: couldn't start {}", self.program);
            return Said::No;
        };
        let (Some(input), Some(output)) = (child.stdin.take(), child.stdout.take()) else {
            return Said::No;
        };
        if self.cancel.hold(child) {
            self.cancel.release();
            return Said::Cancelled;
        }
        // a lock between the check above and the hold, close_prompt had nothing to kill
        if self.cancel.is_locked() {
            self.cancel.release();
            return Said::No;
        }
        let got = talk(input, output, setup, command);
        self.cancel.release();
        if self.cancel.is_cancelled() {
            return Said::Cancelled;
        }
        match got {
            Some(answer) => Said::Yes(answer),
            None => Said::No,
        }
    }
}

// a byte at a time into a buffer that never grows, since it carries the PIN and a BufReader or a reallocating String leaves copies nobody wipes. None at EOF or past the line limit
fn line(output: &mut ChildStdout) -> Option<Zeroizing<String>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(ASSUAN_LINE));
    let mut byte = Zeroizing::new([0u8; 1]);
    loop {
        output.read_exact(&mut *byte).ok()?;
        let [b] = *byte;
        if b == b'\n' {
            break;
        }
        if buf.len() == ASSUAN_LINE {
            return None;
        }
        buf.push(b);
    }
    let text = std::str::from_utf8(&buf).ok()?;
    let mut s = Zeroizing::new(String::with_capacity(text.len()));
    s.push_str(text);
    Some(s)
}

// None for anything but a clean OK
fn talk(
    mut input: ChildStdin,
    mut output: ChildStdout,
    setup: &[String],
    command: &str,
) -> Option<Option<Zeroizing<String>>> {
    let mut read = || line(&mut output);
    let ok = |l: &str| l.starts_with("OK");
    if !ok(&read()?) {
        return None;
    }
    for s in setup {
        writeln!(input, "{s}").ok()?;
        if !ok(&read()?) {
            return None;
        }
    }
    writeln!(input, "{command}").ok()?;
    let mut data = None;
    loop {
        let l = read()?;
        if let Some(d) = l.strip_prefix("D ") {
            data = Some(unescape(d.trim_end_matches('\r')));
        } else if ok(&l) {
            let _ = writeln!(input, "BYE");
            return Some(data);
        } else if !l.starts_with('S') && !l.starts_with('#') {
            return None;
        }
    }
}

// Assuan percent-escapes %, CR and LF in what it carries
fn escape(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

fn unescape(s: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(Vec::with_capacity(s.len()));
    let b = s.as_bytes();
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        let hex = b
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (c, hex) {
            (b'%', Some(v)) => {
                out.push(v);
                i += 3;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    Zeroizing::new(String::from_utf8_lossy(&out).into_owned())
}

impl Prompter for Pinentry {
    fn pin(&mut self, desc: &str, error: Option<&str>) -> Said<Zeroizing<String>> {
        let mut setup = vec![
            "SETTITLE Tacit".to_string(),
            format!("SETDESC {}", escape(desc)),
            "SETPROMPT PIN:".to_string(),
        ];
        if let Some(e) = error {
            setup.push(format!("SETERROR {}", escape(e)));
        }
        match self.ask(&setup, "GETPIN") {
            Said::Yes(Some(pin)) => Said::Yes(pin),
            Said::Yes(None) => Said::Yes(Zeroizing::new(String::new())),
            Said::No => Said::No,
            Said::Cancelled => Said::Cancelled,
        }
    }

    fn confirm(&mut self, desc: &str) -> Said<()> {
        let setup = [
            "SETTITLE Tacit".to_string(),
            format!("SETDESC {}", escape(desc)),
            "SETOK Allow".to_string(),
            "SETCANCEL Deny".to_string(),
        ];
        match self.ask(&setup, "CONFIRM") {
            Said::Yes(_) => Said::Yes(()),
            Said::No => Said::No,
            Said::Cancelled => Said::Cancelled,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    // a pinentry in sh: OK to everything, a PIN for GETPIN, ERR for CONFIRM when told to
    fn fake(dir: &std::path::Path, pin: &str, confirm: bool) -> String {
        // one per call, rewriting a script another test is running fails its spawn (text file busy)
        static MADE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = MADE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = dir.join(format!("pinentry-{n}"));
        let answer = if confirm {
            "OK"
        } else {
            "ERR 83886179 Operation cancelled"
        };
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\necho 'OK ready'\nwhile read cmd rest; do case $cmd in\n\
                 GETPIN) echo 'D {pin}'; echo OK;;\nCONFIRM) echo '{answer}';;\nBYE) exit 0;;\n*) echo OK;;\nesac; done\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path.to_string_lossy().into_owned()
    }

    fn dir() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("tacitd-prompt-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_pin_comes_back_unescaped_and_a_refusal_is_no() {
        let d = dir();
        let mut p = Pinentry {
            program: fake(&d, "12%2534", false),
            cancel: Cancel::default(),
        };
        assert!(
            matches!(p.pin("Sign in to example.com\nas alice", None), Said::Yes(pin) if *pin == "12%34")
        );
        assert!(matches!(p.confirm("Sign in?"), Said::No));
        let mut p = Pinentry {
            program: fake(&d, "1", true),
            cancel: Cancel::default(),
        };
        assert!(matches!(p.confirm("Sign in?"), Said::Yes(())));
        let mut gone = Pinentry {
            program: d.join("no-such-pinentry").to_string_lossy().into_owned(),
            cancel: Cancel::default(),
        };
        assert!(matches!(gone.confirm("Sign in?"), Said::No));
    }

    #[test]
    fn a_cancel_before_the_prompt_means_it_never_opens() {
        let d = dir();
        let cancel = Cancel::default();
        let mut p = Pinentry {
            program: fake(&d, "1", true),
            cancel: cancel.clone(),
        };
        let first = cancel.number();
        cancel.cancel(first);
        cancel.running(first);
        assert!(matches!(p.confirm("Sign in?"), Said::Cancelled));
        cancel.running(cancel.number());
        assert!(matches!(p.confirm("Sign in?"), Said::Yes(())));
    }

    #[test]
    fn a_browser_cancel_never_stops_a_socket_prompt() {
        let d = dir();
        let cancel = Cancel::default();
        let mut p = Pinentry {
            program: fake(&d, "1", true),
            cancel: cancel.clone(),
        };
        // the cancel came after its request was answered
        let late = cancel.number();
        cancel.cancel(late);
        cancel.running(0);
        assert!(matches!(p.confirm("Show bank?"), Said::Yes(())));
        // and one for a request still waiting behind this one
        cancel.cancel(cancel.number());
        assert!(matches!(p.confirm("Show bank?"), Said::Yes(())));
    }

    #[test]
    fn only_the_request_whose_pinentry_is_up_is_prompting() {
        let cancel = Cancel::default();
        let socket = 0;
        let browser = cancel.number();
        cancel.running(socket);
        assert!(!cancel.hold(Command::new("sleep").arg("5").spawn().unwrap()));
        assert!(cancel.prompting(socket));
        assert!(!cancel.prompting(browser));
        cancel.release();
        assert!(!cancel.prompting(socket));
    }

    #[test]
    fn a_lock_stops_prompts_till_the_main_thread_has_dropped_the_session() {
        let d = dir();
        let cancel = Cancel::default();
        let mut p = Pinentry {
            program: fake(&d, "1", true),
            cancel: cancel.clone(),
        };
        cancel.close_prompt();
        assert!(matches!(p.confirm("Show bank?"), Said::No));
        assert!(matches!(p.pin("Show bank?", None), Said::No));
        cancel.lock_done();
        assert!(matches!(p.confirm("Show bank?"), Said::Yes(())));
    }

    #[test]
    fn escaping_round_trips() {
        assert_eq!(escape("a%b\nc\rd"), "a%25b%0Ac%0Dd");
        assert_eq!(*unescape("a%25b%0Ac%0Dd%zz"), "a%b\nc\rd%zz");
    }
}
