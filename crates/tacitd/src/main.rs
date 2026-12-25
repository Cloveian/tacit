// tacitd DIR: holds the vault folder open for you, answers the socket and, through tacit-uhid, the browsers (docs/spec/tacitd.md)
mod ctap;
mod hid;
mod log;
mod logind;
mod ops;
mod prompt;
mod session;
#[cfg(test)]
mod tests;

use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

use ciborium::value::Value;
use rand_core::Rng;
use tacit_core::cbor;
use tacitd::rng::SysRng;
use tacitd::{Res, socket_path, wire};

use crate::hid::{Assembler, Got, Report};
use crate::prompt::{Cancel, Pinentry};
use crate::session::Daemon;

const KEEPALIVE_EVERY: Duration = Duration::from_millis(100);

enum Job {
    // numbered by Cancel
    Ctap(u64, Vec<u8>, Sender<Vec<u8>>),
    // the request, and the name of the program that sent it
    Api(Value, String, Sender<Value>),
    // the screen locked or the machine is going to sleep
    Lock,
    // an admin command wants the folder, and the name of the program asking
    Pause(String, Sender<Value>),
    // the connection that asked for the pause closed
    Resume,
}

// what the other end of the socket calls itself, for the request log. a program can name itself anything, so it's a hint
fn comm(pid: i32) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|c| c.trim().to_string())
        .unwrap_or_else(|_| "?".into())
}

// SIGTERM to the child when tacitd goes, however it goes. systemd's stop takes the whole cgroup, a kill outside it (tests, tools/try-tacitd.sh) would leave gdbus watching logind or a pinentry window nobody answers
// the signal comes when the spawning thread ends, so only for spawns from threads that last as long as tacitd (the core loop, the logind thread)
pub fn ends_with_tacitd(cmd: &mut std::process::Command) -> &mut std::process::Command {
    use std::os::unix::process::CommandExt;
    // SAFETY: getpid has no preconditions
    let tacitd = unsafe { libc::getpid() };
    // SAFETY: between fork and exec only prctl and getppid run, plain syscalls with no locks or allocation
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // tacitd died before the prctl, so no signal is coming
            if libc::getppid() != tacitd {
                return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
            }
            Ok(())
        })
    }
}

fn client(mut s: UnixStream, jobs: Sender<Job>) -> Res<()> {
    let Some(cred) = tacitd::peer(&s).filter(|c| c.uid == tacitd::my_uid()) else {
        return Ok(());
    };
    let name = comm(cred.pid);
    while let Some(body) = wire::read(&mut s)? {
        let mut paused = false;
        let reply = match cbor::decode(&body) {
            Ok(req) if ops::op(&req) == Some("pause") => {
                let (tx, rx) = mpsc::channel();
                jobs.send(Job::Pause(name.clone(), tx))?;
                let reply = rx.recv()?;
                paused = ops::is_ok(&reply);
                reply
            }
            Ok(req) => {
                let (tx, rx) = mpsc::channel();
                jobs.send(Job::Api(req, name.clone(), tx))?;
                rx.recv()?
            }
            Err(e) => ops::failed(e.to_string()),
        };
        // no ? between a pause and hold_pause, or tacitd stays paused for good
        let sent = wire::parts(reply)
            .or_else(|e| wire::parts(ops::failed(e.to_string())))
            .and_then(|parts| parts.iter().try_for_each(|p| wire::send(&mut s, p)));
        if paused {
            return hold_pause(s, sent.is_ok(), &jobs);
        }
        sent?;
    }
    Ok(())
}

// the pause lasts till its connection closes, the admin command done or gone. anything more on it is refused
fn hold_pause(mut s: UnixStream, open: bool, jobs: &Sender<Job>) -> Res<()> {
    if open {
        while let Ok(Some(_)) = wire::read(&mut s) {
            let busy = ops::failed("this connection is holding tacitd paused".into());
            if wire::write(&mut s, &busy).is_err() {
                break;
            }
        }
    }
    jobs.send(Job::Resume)?;
    Ok(())
}

// a kiled admin command can let go of the lock a moment after its connection
fn retake(root: &Path) -> Res<std::fs::File> {
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        match tacitd::device::hold(root) {
            Ok(f) => return Ok(f),
            Err(e) if Instant::now() >= until => {
                return Err(
                    format!("couldn't take the folder back after an admin command: {e}").into(),
                );
            }
            Err(_) => thread::sleep(Duration::from_millis(100)),
        }
    }
}

fn listen(path: &Path, jobs: Sender<Job>) -> Res<()> {
    if let Some(dir) = path.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    // the path is per user, so a second tacitd, on any folder, would take the first one's socket and key
    if UnixStream::connect(path).is_ok() {
        return Err("a tacitd is already running for you".into());
    }
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    thread::spawn(move || {
        for s in listener.incoming().flatten() {
            let jobs = jobs.clone();
            thread::spawn(move || {
                if let Err(e) = client(s, jobs) {
                    eprintln!("tacitd: a client: {e}");
                }
            });
        }
    });
    Ok(())
}

fn send(link: &mut UnixStream, cid: u32, cmd: u8, data: &[u8]) -> io::Result<()> {
    for r in hid::frames(cid, cmd, data) {
        link.write_all(&r)?;
    }
    Ok(())
}

// one browser transaction at a time. while it is open: keepalives, CANCEL, and BUSY for any other channel
fn relay(link: &mut UnixStream, jobs: &Sender<Job>, cancel: &Cancel) -> Res<()> {
    let mut open: Option<Open> = None;
    let got = pump(link, jobs, cancel, &mut open);
    // the browser can't get an answer any more, so its prompt goes
    if let Some(o) = open {
        cancel.cancel(o.request);
    }
    got
}

fn pump(
    link: &mut UnixStream,
    jobs: &Sender<Job>,
    cancel: &Cancel,
    open: &mut Option<Open>,
) -> Res<()> {
    link.set_read_timeout(Some(KEEPALIVE_EVERY))?;
    let mut asm = Assembler::default();
    let mut inbox = Vec::new();
    let mut last_keepalive = Instant::now();
    loop {
        if let Some(o) = open.as_ref() {
            match o.reply.try_recv() {
                Ok(reply) => {
                    send(link, o.cid, hid::CBOR, &reply)?;
                    *open = None;
                }
                Err(mpsc::TryRecvError::Empty) if last_keepalive.elapsed() >= KEEPALIVE_EVERY => {
                    let status = if cancel.prompting(o.request) {
                        hid::STATUS_UPNEEDED
                    } else {
                        hid::STATUS_PROCESSING
                    };
                    send(link, o.cid, hid::KEEPALIVE, &[status])?;
                    last_keepalive = Instant::now();
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => *open = None,
            }
        }
        if let Some(cid) = asm.timed_out() {
            send(link, cid, hid::ERROR, &[hid::ERR_MSG_TIMEOUT])?;
        }
        // a read can stop patrway through a report, so they are cut from what has come in
        let mut chunk = [0u8; 256];
        match link.read(&mut chunk) {
            Ok(0) => return Ok(()),
            Ok(n) => inbox.extend_from_slice(chunk.get(..n).unwrap_or_default()),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e.into()),
        }
        while inbox.len() >= 64 {
            let mut r: Report = [0; 64];
            r.iter_mut()
                .zip(inbox.drain(..64))
                .for_each(|(a, b)| *a = b);
            if let Some(next) = handle_report(&r, link, jobs, cancel, &mut asm, open)? {
                last_keepalive = next;
            }
        }
    }
}

// the transaction a channel has open
struct Open {
    cid: u32,
    request: u64,
    reply: Receiver<Vec<u8>>,
}

// a report from the browser. Some(now) when it opened a transaction
fn handle_report(
    r: &Report,
    link: &mut UnixStream,
    jobs: &Sender<Job>,
    cancel: &Cancel,
    asm: &mut Assembler,
    open: &mut Option<Open>,
) -> Res<Option<Instant>> {
    let busy = open.as_ref().map(|o| (o.cid, o.request));
    let m = match asm.take(r) {
        Got::Message(m) => m,
        Got::Error(cid, code) => {
            send(link, cid, hid::ERROR, &[code])?;
            return Ok(None);
        }
        Got::Nothing => return Ok(None),
    };
    let mine = busy.filter(|(cid, _)| *cid == m.cid).map(|(_, r)| r);
    match m.cmd {
        hid::INIT => {
            let Some(nonce) = m.data.get(..8) else {
                send(link, m.cid, hid::ERROR, &[hid::ERR_INVALID_LEN])?;
                return Ok(None);
            };
            // a resync drops the transaction, its answer included
            if let Some(request) = mine {
                cancel.cancel(request);
                *open = None;
            }
            let new = if m.cid == hid::BROADCAST {
                SysRng.next_u32()
            } else {
                m.cid
            };
            let mut reply = nonce.to_vec();
            reply.extend_from_slice(&new.to_be_bytes());
            reply.extend_from_slice(&[2, 0, 1, 0, hid::CAPABILITIES]);
            send(link, m.cid, hid::INIT, &reply)?;
        }
        hid::CANCEL => {
            if let Some(request) = mine {
                cancel.cancel(request);
            }
        }
        _ if busy.is_some() => send(link, m.cid, hid::ERROR, &[hid::ERR_CHANNEL_BUSY])?,
        hid::PING => send(link, m.cid, hid::PING, &m.data)?,
        hid::WINK => send(link, m.cid, hid::WINK, &[])?,
        hid::CBOR => {
            let request = cancel.number();
            let (tx, rx) = mpsc::channel();
            jobs.send(Job::Ctap(request, m.data, tx))?;
            *open = Some(Open {
                cid: m.cid,
                request,
                reply: rx,
            });
            return Ok(Some(Instant::now()));
        }
        _ => send(link, m.cid, hid::ERROR, &[hid::ERR_INVALID_CMD])?,
    }
    Ok(None)
}

// tacit-uhid makes the key while this is connected. without it tacitd still serves the socket, and tries again now and then
fn link(path: PathBuf, jobs: Sender<Job>, cancel: Cancel) {
    thread::spawn(move || {
        let mut said = false;
        loop {
            match UnixStream::connect(&path) {
                Ok(mut s) => {
                    eprintln!("tacitd: the virtual key is up");
                    said = false;
                    if let Err(e) = relay(&mut s, &jobs, &cancel) {
                        eprintln!("tacitd: the virtual key went: {e}");
                    }
                }
                Err(e) if !said => {
                    eprintln!(
                        "tacitd: no tacit-uhid at {} ({e}), trying again every 5 s",
                        path.display()
                    );
                    said = true;
                }
                Err(_) => {}
            }
            thread::sleep(Duration::from_secs(5));
        }
    });
}

fn uhid_path() -> PathBuf {
    if let Ok(p) = std::env::var("TACIT_UHID") {
        return p.into();
    }
    let user = std::env::var("USER").unwrap_or_default();
    PathBuf::from(format!("/run/tacit-uhid/{user}.sock"))
}

fn run(root: PathBuf) -> Res<()> {
    // SAFETY: prctl with PR_SET_DUMPABLE takes plain integers
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err("couldn't make tacitd undumpable".into());
    }
    tacitd::device::ids(&root)?;
    let mut _held = Some(tacitd::device::hold(&root)?);
    let (jobs, rx) = mpsc::channel();
    let path = socket_path()?;
    listen(&path, jobs.clone())?;
    let cancel = Cancel::default();
    logind::watch(jobs.clone(), cancel.clone());
    link(uhid_path(), jobs, cancel.clone());
    eprintln!("tacitd: serving {} on {}", root.display(), path.display());
    let mut d = Daemon::new(root, Pinentry::from_env(cancel.clone()));
    d.index_from_device();
    loop {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(Job::Ctap(request, msg, reply)) => {
                cancel.running(request);
                let _ = reply.send(d.ctap(&msg));
                cancel.running(0);
            }
            Ok(Job::Api(mut req, client, reply)) => {
                let answer = ops::handle(&mut d, &req, &client);
                cbor::wipe(&mut req);
                // a client gone before its answer leaves it here, still to be wiped
                if let Err(mpsc::SendError(mut answer)) = reply.send(answer) {
                    cbor::wipe(&mut answer);
                }
            }
            Ok(Job::Lock) => {
                d.drop_session();
                cancel.lock_done();
            }
            Ok(Job::Pause(client, reply)) => {
                let answer = if d.paused {
                    ops::failed("tacitd is already paused for another admin command".into())
                } else {
                    d.note("pause", &client, "ok", "");
                    d.pause();
                    _held = None;
                    ops::ok(vec![])
                };
                let _ = reply.send(answer);
            }
            Ok(Job::Resume) => {
                _held = Some(retake(&d.root)?);
                d.resume();
            }
            Err(RecvTimeoutError::Timeout) => d.expire(),
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let got = match args.as_slice() {
        [dir] => run(PathBuf::from(dir)),
        _ => Err("usage: tacitd DIR".into()),
    };
    if let Err(e) = got {
        eprintln!("tacitd: {e}");
        std::process::exit(1);
    }
}
