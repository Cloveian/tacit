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
        // TACIT_PANEL_TYPED=1, the forms take a typed password and TOTP seed. testing only, Qt keeps unwiped copies of what's typed (todo, goes once there's a real input)
        #[qproperty(bool, typed)]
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

        // the title, user name and URL behind a get, for the edit form
        #[qinvokable]
        fn details(self: Pin<&mut Vault>, id: &QString);

        #[qsignal]
        fn detailed(
            self: Pin<&mut Vault>,
            id: QString,
            title: QString,
            username: QString,
            url: QString,
        );

        // the testing shortcut's two fields, for the next add or edit. dropped unless typed is on
        #[qinvokable]
        fn type_secrets(self: Pin<&mut Vault>, password: &QString, totp: &QString);

        // a new login with a password of length symbols made here, or the typed one
        #[qinvokable]
        fn add(
            self: Pin<&mut Vault>,
            title: &QString,
            username: &QString,
            url: &QString,
            length: i32,
        );

        // only what changed goes to tacitd, and a new password when length isn't 0 or one was typed
        #[qinvokable]
        fn edit(
            self: Pin<&mut Vault>,
            id: &QString,
            title: &QString,
            username: &QString,
            url: &QString,
            length: i32,
        );

        #[qsignal]
        fn saved(self: Pin<&mut Vault>);
    }

    impl cxx_qt::Threading for Vault {}
}

pub struct VaultRust {
    state: QString,
    left: i32,
    items: QString,
    problem: QString,
    shot: QString,
    typed: bool,
    // what type_secrets() got, taken by the next add or edit
    typed_in: Typed,
    notice: QString,
    busy: QString,
    revealed: QString,
    revealed_for: QString,
    code: QString,
    code_for: QString,
    code_left: i32,
    // what details() last fetched
    known: Option<Known>,
    // a status call waiting on tacitd
    asking: bool,
    // problem holds a status error, which the next status that works clears, and not a list or lock error
    status_failed: bool,
}

struct Known {
    id: String,
    fields: [String; 3],
}

const EDITABLE: [&str; 3] = ["title", "username", "url"];

impl Default for VaultRust {
    fn default() -> Self {
        Self {
            state: QString::from("down"),
            left: -1,
            items: QString::from("[]"),
            problem: QString::default(),
            shot: QString::from(&std::env::var("TACIT_PANEL_SHOT").unwrap_or_default()),
            typed: std::env::var_os("TACIT_PANEL_TYPED").is_some_and(|v| v == "1"),
            typed_in: Typed::default(),
            notice: QString::default(),
            busy: QString::default(),
            revealed: QString::default(),
            revealed_for: QString::default(),
            code: QString::default(),
            code_for: QString::default(),
            code_left: 0,
            known: None,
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

// an item's fields through `get`, which asks for a click. the reply, password and all, is wiped when it goes
fn got<T>(id: &str, take: impl FnOnce(&[(Value, Value)]) -> Res<T>) -> Res<T> {
    let r = call(&mut running()?, "get", vec![(text("name"), text(id))])?;
    take(
        field(&r, "fields")
            .and_then(Value::as_map)
            .ok_or("tacitd's answer has no fields")?,
    )
}

fn get_field(id: &str, name: &str) -> Res<Zeroizing<String>> {
    got(id, |fields| {
        let value = field(fields, name)
            .and_then(Value::as_text)
            .ok_or_else(|| format!("that item has no {name}"))?;
        Ok(Zeroizing::new(value.to_owned()))
    })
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

// safe() like the list, so a field nobody touched compares equal
fn editable(id: &str) -> Res<[String; 3]> {
    got(id, |fields| {
        Ok(EDITABLE.map(|name| safe(shown(fields, name))))
    })
}

// every filled field for an add, or only the ones that changed against what details() fetched
fn to_send(before: Option<&[String; 3]>, now: [&QString; 3]) -> Vec<(Value, Value)> {
    let was = before.map_or([None; 3], |b| b.each_ref().map(Some));
    EDITABLE
        .iter()
        .zip(now.map(QString::to_string))
        .zip(was)
        .filter(|((_, v), was)| was.map_or(!v.is_empty(), |w| *w != *v))
        .map(|((name, v), _)| (text(name), text(&v)))
        .collect()
}

// the password is made here, or was typed, and goes into the request, which call() wipes once sent. tacitd checks the seed is base32
fn with_secrets(
    mut fields: Vec<(Value, Value)>,
    length: i32,
    typed: &Typed,
) -> Vec<(Value, Value)> {
    if !typed.password.is_empty() {
        fields.push((
            text("password"),
            Value::Text(typed.password.as_str().to_owned()),
        ));
    } else if let Ok(n @ 1..) = usize::try_from(length) {
        let pw = tacit_core::login::generate(n, &mut tacitd::rng::SysRng);
        fields.push((text("password"), Value::Text(pw.as_str().to_owned())));
    }
    if !typed.totp.is_empty() {
        fields.push((text("totp"), Value::Text(typed.totp.as_str().to_owned())));
    }
    fields
}

// what the testing shortcut's fields held, nothing when it's off, whatever the window sent
#[derive(Default)]
struct Typed {
    password: Zeroizing<String>,
    totp: Zeroizing<String>,
}

impl Typed {
    fn from(on: bool, password: &QString, totp: &QString) -> Self {
        let take = |s: &QString| Zeroizing::new(if on { s.to_string() } else { String::new() });
        Self {
            password: take(password),
            totp: take(totp),
        }
    }
}

fn save(op: &str, id: Option<&str>, fields: Vec<(Value, Value)>) -> Res<()> {
    let mut args = vec![(text("fields"), Value::Map(fields))];
    if let Some(id) = id {
        args.push((text("name"), text(id)));
    }
    call(&mut running()?, op, args).map(drop)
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

fn done_saving(mut v: Pin<&mut qobject::Vault>, _: String, (): ()) {
    v.as_mut().rust_mut().known = None;
    v.as_mut().set_notice(QString::from("Saved"));
    v.as_mut().saved();
    v.refresh();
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

    fn details(mut self: Pin<&mut Self>, id: &QString) {
        // an old one could be from before a change
        self.as_mut().rust_mut().known = None;
        self.act(id, editable, |mut v, id, fields| {
            let [title, username, url] = fields.each_ref().map(QString::from);
            v.as_mut().rust_mut().known = Some(Known {
                id: id.clone(),
                fields,
            });
            v.detailed(QString::from(&id), title, username, url);
        });
    }

    fn type_secrets(mut self: Pin<&mut Self>, password: &QString, totp: &QString) {
        let typed = Typed::from(self.typed, password, totp);
        self.as_mut().rust_mut().typed_in = typed;
    }

    fn add(
        mut self: Pin<&mut Self>,
        title: &QString,
        username: &QString,
        url: &QString,
        length: i32,
    ) {
        let fields = to_send(None, [title, username, url]);
        let typed = std::mem::take(&mut self.as_mut().rust_mut().typed_in);
        self.act(
            &QString::from("new"),
            move |_| save("add", None, with_secrets(fields, length, &typed)),
            done_saving,
        );
    }

    fn edit(
        mut self: Pin<&mut Self>,
        id: &QString,
        title: &QString,
        username: &QString,
        url: &QString,
        length: i32,
    ) {
        let typed = std::mem::take(&mut self.as_mut().rust_mut().typed_in);
        let id_s = id.to_string();
        // kept till the save works, a retry after a refused prompt still sends only what changed
        let before = self
            .known
            .as_ref()
            .filter(|k| k.id == id_s)
            .map(|k| &k.fields);
        let fields = to_send(before, [title, username, url]);
        self.act(
            id,
            move |id| match with_secrets(fields, length, &typed) {
                f if f.is_empty() => Ok(()),
                f => save("edit", Some(id), f),
            },
            done_saving,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(fields: &[(Value, Value)]) -> Vec<String> {
        fields
            .iter()
            .filter_map(|(k, _)| k.as_text().map(str::to_owned))
            .collect()
    }

    fn value<'a>(fields: &'a [(Value, Value)], name: &str) -> Option<&'a str> {
        fields
            .iter()
            .find(|(k, _)| k.as_text() == Some(name))
            .and_then(|(_, v)| v.as_text())
    }

    #[test]
    fn a_typed_password_goes_instead_of_a_made_one_and_the_seed_along() {
        let typed = Typed::from(
            true,
            &QString::from("hunter2"),
            &QString::from("JBSWY3DPEHPK3PXP"),
        );
        let f = with_secrets(Vec::new(), 20, &typed);
        assert_eq!(names(&f), ["password", "totp"]);
        assert_eq!(value(&f, "password"), Some("hunter2"));
        assert_eq!(value(&f, "totp"), Some("JBSWY3DPEHPK3PXP"));
    }

    #[test]
    fn with_the_shortcut_off_nothing_typed_gets_through() {
        let typed = Typed::from(
            false,
            &QString::from("hunter2"),
            &QString::from("JBSWY3DPEHPK3PXP"),
        );
        let f = with_secrets(Vec::new(), 20, &typed);
        assert_eq!(names(&f), ["password"]);
        assert_eq!(value(&f, "password").map(str::len), Some(20));
        assert!(with_secrets(Vec::new(), 0, &typed).is_empty());
    }
}
