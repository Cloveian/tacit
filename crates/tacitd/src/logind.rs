// the screen locking and the machine going to sleep, from logind (design.md, Invariants: the session and UV keys go then)
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::mpsc::Sender;
use std::thread;
use std::time::Duration;

use crate::Job;

// a line of `gdbus monitor` that means the keys go. any session's lock counts, so guessing the wrong session never misses one
pub fn locks(line: &str) -> bool {
    line.contains("org.freedesktop.login1.Session.Lock ")
        || line.contains("org.freedesktop.login1.Manager.PrepareForSleep (true")
        || line.contains("'LockedHint': <true>")
}

// `gdbus monitor` subscribes like any client, monitoring with busctl or dbus-monitor needs root. without gdbus, or when it dies, the session is dropped
pub fn watch(jobs: Sender<Job>, cancel: crate::prompt::Cancel) {
    thread::spawn(move || {
        // said once till gdbus is back, every 5 s would fill the journal
        let mut said = false;
        loop {
            let mut cmd = Command::new("gdbus");
            cmd.args(["monitor", "--system", "--dest", "org.freedesktop.login1"])
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            let child = crate::ends_with_tacitd(&mut cmd).spawn();
            let why = match child {
                Ok(mut c) => {
                    if let Some(out) = c.stdout.take() {
                        for line in BufReader::new(out).lines().map_while(Result::ok) {
                            said = false;
                            if locks(&line) {
                                // the main thread may be inside a prompt, so that goes first, then the keys
                                cancel.close_prompt();
                                if jobs.send(Job::Lock).is_err() {
                                    return;
                                }
                            }
                        }
                    }
                    let _ = c.wait();
                    "lost logind's lock and sleep signals".to_string()
                }
                Err(e) => format!("can't watch for the screen locking ({e}), is gdbus installed?"),
            };
            if !said {
                eprintln!("tacitd: {why}, the session dropped, trying again every 5 s");
                said = true;
            }
            if jobs.send(Job::Lock).is_err() {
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
