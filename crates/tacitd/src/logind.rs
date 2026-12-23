// the screen locking and the machine going to sleep, from logind (design.md, Invariants: the session and UV keys go then).
// `gdbus monitor` subscribes like any client, where busctl's and dbus-monitor's monitoring need root. any session's lock
// counts, so a lock is never missed by guessing the wrong session. without gdbus, or when it dies, the session is dropped
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::mpsc::Sender;
use std::thread;
use std::time::Duration;

// a line of `gdbus monitor` that means the keys go
pub fn locks(line: &str) -> bool {
    line.contains("org.freedesktop.login1.Session.Lock ")
        || line.contains("org.freedesktop.login1.Manager.PrepareForSleep (true")
        || line.contains("'LockedHint': <true>")
}

pub fn watch<J: Send + 'static>(jobs: Sender<J>, lock: fn() -> J) {
    thread::spawn(move || {
        loop {
            let child = Command::new("gdbus")
                .args(["monitor", "--system", "--dest", "org.freedesktop.login1"])
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn();
            match child {
                Ok(mut c) => {
                    if let Some(out) = c.stdout.take() {
                        for line in BufReader::new(out).lines().map_while(Result::ok) {
                            if locks(&line) && jobs.send(lock()).is_err() {
                                return;
                            }
                        }
                    }
                    let _ = c.wait();
                    eprintln!(
                        "tacitd: lost logind's lock and sleep signals, the session dropped until they're back"
                    );
                }
                Err(e) => eprintln!(
                    "tacitd: can't watch for the screen locking ({e}), is gdbus installed? the session dropped, trying again in 5 s"
                ),
            }
            if jobs.send(lock()).is_err() {
                return;
            }
            thread::sleep(Duration::from_secs(5));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_gdbus_prints_for_a_lock_or_sleep_drops_the_keys() {
        assert!(locks(
            "/org/freedesktop/login1/session/_32: org.freedesktop.login1.Session.Lock ()"
        ));
        assert!(locks(
            "/org/freedesktop/login1: org.freedesktop.login1.Manager.PrepareForSleep (true,)"
        ));
        assert!(locks(
            "/org/freedesktop/login1/session/_32: org.freedesktop.DBus.Properties.PropertiesChanged ('org.freedesktop.login1.Session', {'LockedHint': <true>}, @as [])"
        ));
        assert!(!locks(
            "/org/freedesktop/login1: org.freedesktop.login1.Manager.PrepareForSleep (false,)"
        ));
        assert!(!locks(
            "/org/freedesktop/login1/session/_32: org.freedesktop.login1.Session.Unlock ()"
        ));
        assert!(!locks(
            "/org/freedesktop/login1/session/_32: org.freedesktop.DBus.Properties.PropertiesChanged ('org.freedesktop.login1.Session', {'LockedHint': <false>}, @as [])"
        ));
    }
}
