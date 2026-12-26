// the window's one object, tacitd's state and the list
use std::pin::Pin;

use ciborium::value::Value;
use cxx_qt::{CxxQtType, Threading};
use cxx_qt_lib::QString;
use tacitd::client::{self, call, field, safe, shown, text};
use zeroize::Zeroizing;

use crate::clip::ffi::{clear_clipboard_if_ours, set_clipboard};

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
        // a line for the window after an action: "copied", "deleted"
        #[qproperty(QString, notice)]
        // the item an action waits on tacitd for, empty when none does
        #[qproperty(QString, busy)]
        // a password the user asked to see, and whose. the window hides it again after 30 s
        #[qproperty(QString, revealed)]
        #[qproperty(QString, revealed_for)]
        // a TOTP code, whose, and its seconds left when it came
        #[qproperty(QString, code)]
        #[qproperty(QString, code_for)]
        #[qproperty(i32, code_left)]
        type Vault = super::VaultRust;

        #[qinvokable]
        fn status(self: Pin<&mut Vault>);

        #[qinvokable]
        fn refresh(self: Pin<&mut Vault>);

        #[qinvokable]
        fn lock(self: Pin<&mut Vault>);

        // what: "username" or "password"
        #[qinvokable]
        fn copy(self: Pin<&mut Vault>, id: &QString, what: &QString);

        #[qinvokable]
        fn reveal(self: Pin<&mut Vault>, id: &QString);

        #[qinvokable]
        fn hide(self: Pin<&mut Vault>);

        #[qinvokable]
        fn totp(self: Pin<&mut Vault>, id: &QString);

        #[qinvokable]
        fn remove(self: Pin<&mut Vault>, id: &QString);

        // empties the clipboard if what's on it is still the panel's
        #[qinvokable]
        fn clear_clipboard(self: Pin<&mut Vault>);

        // something went on the clipboard, the window clears it 30 s later
        #[qsignal]
        fn copied(self: Pin<&mut Vault>);
    }

    impl cxx_qt::Threading for Vault {}
}

pub struct VaultRust {
    state: QString,
    left: i32,
    items: QString,
    problem: QString,
    shot: QString,
    notice: QString,
    busy: QString,
    revealed: QString,
    revealed_for: QString,
    code: QString,
    code_for: QString,
    code_left: i32,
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
            notice: QString::default(),
            busy: QString::default(),
            revealed: QString::default(),
            revealed_for: QString::default(),
            code: QString::default(),
            code_for: QString::default(),
            code_left: 0,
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

// one field of an item, through `get`, which asks for a click
fn get_field(id: &str, name: &str) -> Res<Zeroizing<String>> {
    let r = call(&mut running()?, "get", vec![(text("name"), text(id))])?;
    let fields = field(&r, "fields")
        .and_then(Value::as_map)
        .ok_or("tacitd's answer has no fields")?;
    let value = field(fields, name)
        .and_then(Value::as_text)
        .ok_or_else(|| format!("that item has no {name}"))?;
    Ok(Zeroizing::new(value.to_owned()))
}

fn totp_now(id: &str) -> Res<(Zeroizing<String>, i32)> {
    let r = call(&mut running()?, "totp", vec![(text("name"), text(id))])?;
    let code = field(&r, "code")
        .and_then(Value::as_text)
        .ok_or("tacitd's answer has no code")?;
    let left = field(&r, "left")
        .and_then(Value::as_integer)
        .and_then(|n| i32::try_from(n).ok())
        .unwrap_or(0);
    Ok((Zeroizing::new(code.to_owned()), left))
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
                    if st.state != "open" {
                        v.as_mut().forget(None);
                    }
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

    // one action at a time, with its item busy till tacitd answers. a click while a prompt is up does nothing
    fn act<T: Send + 'static>(
        mut self: Pin<&mut Self>,
        id: &QString,
        work: impl FnOnce(&str) -> Res<T> + Send + 'static,
        done: impl FnOnce(Pin<&mut qobject::Vault>, String, T) + Send + 'static,
    ) {
        if !self.busy().is_empty() {
            return;
        }
        self.as_mut().set_busy(id.clone());
        self.as_mut().set_notice(QString::default());
        let id = id.to_string();
        later(
            &self,
            move || work(&id).map(|got| (id, got)),
            |mut v, got| {
                v.as_mut().set_busy(QString::default());
                match got {
                    Ok((id, got)) => done(v, id, got),
                    // a refused prompt or an item without a seed, a passing line rather than the red one that stays
                    Err(e) => v.as_mut().set_notice(QString::from(&e)),
                }
            },
        );
    }

    fn copy(self: Pin<&mut Self>, id: &QString, what: &QString) {
        let what = what.to_string();
        let name = what.clone();
        self.act(
            id,
            move |id| get_field(id, &name),
            move |mut v, _, value| {
                set_clipboard(value.as_bytes(), what == "password");
                v.as_mut().copied();
                v.as_mut().set_notice(QString::from(&format!(
                    "Copied the {what}, cleared from the clipboard in 30 s"
                )));
            },
        );
    }

    fn reveal(self: Pin<&mut Self>, id: &QString) {
        self.act(
            id,
            |id| get_field(id, "password"),
            // the one place a password goes into Qt, on purpose
            |mut v, id, pw| {
                v.as_mut().set_revealed_for(QString::from(&id));
                v.as_mut().set_revealed(QString::from(pw.as_str()));
            },
        );
    }

    fn hide(mut self: Pin<&mut Self>) {
        self.as_mut().set_revealed(QString::default());
        self.as_mut().set_revealed_for(QString::default());
    }

    // a shown password and a code go with the vault, or with their item
    fn forget(mut self: Pin<&mut Self>, id: Option<&str>) {
        let gone = |of: &QString| id.is_none_or(|id| of.to_string() == id);
        if gone(self.revealed_for()) {
            self.as_mut().hide();
        }
        if gone(self.code_for()) {
            self.as_mut().set_code(QString::default());
        }
    }

    fn totp(self: Pin<&mut Self>, id: &QString) {
        self.act(id, totp_now, |mut v, id, (code, left)| {
            // code last, the window reads the other two when it changes
            v.as_mut().set_code_left(left);
            v.as_mut().set_code_for(QString::from(&id));
            v.as_mut().set_code(QString::from(code.as_str()));
        });
    }

    fn remove(self: Pin<&mut Self>, id: &QString) {
        self.act(
            id,
            |id| call(&mut running()?, "rm", vec![(text("name"), text(id))]).map(drop),
            |mut v, id, ()| {
                v.as_mut().forget(Some(&id));
                v.as_mut().set_notice(QString::from("Deleted"));
                v.refresh();
            },
        );
    }

    fn clear_clipboard(self: Pin<&mut Self>) {
        clear_clipboard_if_ours();
    }
}
