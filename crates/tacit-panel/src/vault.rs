// the window's one object, tacitd's state and the list
use std::pin::Pin;

use ciborium::value::Value;
use cxx_qt::{CxxQtType, Threading};
use cxx_qt_lib::QString;
use tacitd::client::{self, call, field, safe, shown};

#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;
    }

    extern "RustQt" {
        #[qobject]
        #[qml_element]
        // "down" (no tacitd), "locked", "open" or "paused" (an admin command has the folder)
        #[qproperty(QString, state)]
        // seconds left in the session, -1 for none
        #[qproperty(i32, left)]
        // the list as JSON, index-level names only
        #[qproperty(QString, items)]
        #[qproperty(QString, problem)]
        // TACIT_PANEL_SHOT, where a pictrue of the window goes before it quits. for docs and looking without a screen
        #[qproperty(QString, shot)]
        type Vault = super::VaultRust;

        #[qinvokable]
        fn status(self: Pin<&mut Vault>);

        #[qinvokable]
        fn refresh(self: Pin<&mut Vault>);

        #[qinvokable]
        fn lock(self: Pin<&mut Vault>);
    }

    impl cxx_qt::Threading for Vault {}
}

pub struct VaultRust {
    state: QString,
    left: i32,
    items: QString,
    problem: QString,
    shot: QString,
    // a status call waiting on tacitd
    asking: bool,
    // problem holds a status error, which the next status that works clears, and not a list or lock error
    status_failed: bool,
}

impl Default for VaultRust {
    fn default() -> Self {
        Self {
            state: QString::from("down"),
            left: -1,
            items: QString::from("[]"),
            problem: QString::default(),
            shot: QString::from(&std::env::var("TACIT_PANEL_SHOT").unwrap_or_default()),
            asking: false,
            status_failed: false,
        }
    }
}

type Res<T> = Result<T, Box<dyn std::error::Error>>;

struct Status {
    state: &'static str,
    left: i32,
}

fn status_now() -> Res<Status> {
    let Some(mut s) = client::connect()? else {
        return Ok(Status {
            state: "down",
            left: -1,
        });
    };
    let st = call(&mut s, "status", vec![])?;
    let yes = |name| field(&st, name) == Some(&Value::Bool(true));
    let state = if yes("paused") {
        "paused"
    } else if yes("locked") {
        "locked"
    } else {
        "open"
    };
    let left = field(&st, "session_left")
        .and_then(Value::as_integer)
        .and_then(|n| i32::try_from(n).ok())
        .filter(|&n| n > 0)
        .unwrap_or(-1);
    Ok(Status { state, left })
}

fn running() -> Res<std::os::unix::net::UnixStream> {
    Ok(client::connect()?.ok_or("tacitd isn't running")?)
}

fn list_now() -> Res<String> {
    let r = call(&mut running()?, "list", vec![])?;
    let mut rows: Vec<_> = field(&r, "items")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_map)
        .map(|m| ["title", "username", "id", "kind"].map(|name| safe(shown(m, name))))
        .collect();
    // by title, then username
    rows.sort();
    let items = rows
        .into_iter()
        .map(|[title, username, id, kind]| {
            serde_json::json!({ "id": id, "kind": kind, "title": title, "username": username })
        })
        .collect();
    Ok(serde_json::Value::Array(items).to_string())
}

// work on a thread of its own, done back on the window's thread. a call can wait on a prompt as long as the user takes
fn later<T: Send + 'static>(
    v: &qobject::Vault,
    work: impl FnOnce() -> Res<T> + Send + 'static,
    done: impl FnOnce(Pin<&mut qobject::Vault>, Result<T, String>) + Send + 'static,
) {
    let qt = v.qt_thread();
    std::thread::spawn(move || {
        let got = work().map_err(|e| e.to_string());
        // an error here means the window is gone, and so is whoever wanted the answer
        let _ = qt.queue(move |v| done(v, got));
    });
}

impl qobject::Vault {
    // one at a time, a prompt holds up tacitd's answers and the timer would pile up a thread every 2 s
    fn status(mut self: Pin<&mut Self>) {
        if self.asking {
            return;
        }
        self.as_mut().rust_mut().asking = true;
        later(&self, status_now, |mut v, got| {
            v.as_mut().rust_mut().asking = false;
            match got {
                Ok(st) => {
                    v.as_mut().set_state(QString::from(st.state));
                    v.as_mut().set_left(st.left);
                    if v.status_failed {
                        v.as_mut().rust_mut().status_failed = false;
                        v.as_mut().set_problem(QString::default());
                    }
                }
                Err(e) => {
                    v.as_mut().rust_mut().status_failed = true;
                    v.as_mut().set_problem(QString::from(&e));
                }
            }
        });
    }

    fn refresh(self: Pin<&mut Self>) {
        later(&self, list_now, |mut v, got| match got {
            Ok(items) => {
                v.as_mut().set_items(QString::from(&items));
                v.as_mut().rust_mut().status_failed = false;
                v.as_mut().set_problem(QString::default());
            }
            Err(e) => {
                v.as_mut().rust_mut().status_failed = false;
                v.as_mut().set_problem(QString::from(&e));
            }
        });
    }

    fn lock(self: Pin<&mut Self>) {
        let work = || call(&mut running()?, "lock", vec![]).map(drop);
        later(&self, work, |mut v, got| {
            if let Err(e) = got {
                v.as_mut().rust_mut().status_failed = false;
                v.as_mut().set_problem(QString::from(&e));
            }
            // one still waiting would make this one skip, and the window show "open" for 2 s
            v.as_mut().rust_mut().asking = false;
            v.status();
        });
    }
}
