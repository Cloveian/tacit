// when tacitd is serving this folder, the everyday commands go through its socket (tacitd.md, Socket API) and it does the asking
use std::os::unix::net::UnixStream;
use std::path::Path;

use ciborium::value::Value;
use tacit_core::cbor;
use tacitd::wire;
use zeroize::Zeroizing;

use crate::ceremony::ask_password_and_keys;
use crate::{
    Given, Opts, Res, changes, code_line, device, export_flags, given, hex, print_export,
    shown_fields,
};

pub const THROUGH_TACITD: [&str; 7] = ["list", "get", "totp", "add", "edit", "rm", "export"];

fn text(s: &str) -> Value {
    Value::Text(s.into())
}

// a reply can hold a password, so it's wiped when it goes
struct Reply(Vec<(Value, Value)>);

impl Drop for Reply {
    fn drop(&mut self) {
        for (k, v) in &mut self.0 {
            cbor::wipe(k);
            cbor::wipe(v);
        }
    }
}

impl std::ops::Deref for Reply {
    type Target = [(Value, Value)];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

fn call(s: &mut UnixStream, op: &str, mut args: Vec<(Value, Value)>) -> Res<Reply> {
    args.push((text("op"), text(op)));
    let mut req = Value::Map(args);
    let sent = wire::write(s, &req);
    cbor::wipe(&mut req);
    sent?;
    let reply = Reply(
        wire::read_reply(s)?
            .ok_or("tacitd hung up")?
            .into_map()
            .map_err(|_| "tacitd answered something that isn't a map")?,
    );
    if field(&reply, "ok") == Some(&Value::Bool(true)) {
        return Ok(reply);
    }
    let why = field(&reply, "err")
        .and_then(Value::as_text)
        .unwrap_or("no reason given");
    Err(format!("tacitd: {why}").into())
}

fn field<'a>(m: &'a [(Value, Value)], name: &str) -> Option<&'a Value> {
    m.iter()
        .find(|(k, _)| k.as_text() == Some(name))
        .map(|(_, v)| v)
}

fn shown<'a>(m: &'a [(Value, Value)], name: &str) -> &'a str {
    field(m, name).and_then(Value::as_text).unwrap_or_default()
}

// site or program text made safe for a terminal: a control char (an escape that rewrites the screen or sets the clipbaord) or bidi override shows as its code
// sized up front, it can be a password
pub(crate) fn safe(s: &str) -> String {
    let hidden = |c: char| c.is_control() || tacitd::bidi(c);
    // an escape is at most 10 bytes, \u{10ffff}
    let mut out = String::with_capacity(s.len() + 10 * s.chars().filter(|&c| hidden(c)).count());
    for c in s.chars() {
        if hidden(c) {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

fn short(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

// logins only go to a tacitd running as you, whatever a wrongly set XDG_RUNTIME_DIR points at
fn mine(s: &UnixStream) -> Res<()> {
    if tacitd::peer(s).is_some_and(|c| c.uid == tacitd::my_uid()) {
        Ok(())
    } else {
        Err("what answers on the tacitd socket isn't running as you".into())
    }
}

// the socket, if a tacitd is up and serving this folder's vault as this device
pub fn tacitd_for(root: &Path) -> Res<Option<UnixStream>> {
    let Ok((vault, me)) = device::ids(root) else {
        return Ok(None);
    };
    // no XDG_RUNTIME_DIR (ssh, a container) means no tacitd either
    let Ok(path) = tacitd::socket_path() else {
        return Ok(None);
    };
    let Ok(mut s) = UnixStream::connect(path) else {
        return Ok(None);
    };
    mine(&s)?;
    let st = call(&mut s, "status", vec![])?;
    let same = shown(&st, "vault") == hex(&vault) && shown(&st, "device") == hex(&me);
    Ok(same.then_some(s))
}

// for an admin command, tacitd lets go of the folder while the returned connection stays open
pub fn pause_for(root: &Path) -> Res<Option<UnixStream>> {
    let Some(mut s) = tacitd_for(root)? else {
        return Ok(None);
    };
    // the admin command just before can still be handing the folder back
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        match call(&mut s, "pause", vec![]) {
            Ok(_) => return Ok(Some(s)),
            Err(e)
                if e.to_string().ends_with(tacitd::ALREADY_PAUSED)
                    && std::time::Instant::now() < until =>
            {
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            Err(e) => return Err(e),
        }
    }
}

pub fn run(cmd: &str, o: &Opts, mut s: UnixStream) -> Res<()> {
    let name = || -> Res<Vec<(Value, Value)>> { Ok(vec![(text("name"), text(o.name()?))]) };
    let fields = |given: Vec<Given>| -> Res<Value> {
        let mut m = Vec::new();
        for (n, _, v) in given {
            m.push((text(n), Value::Text(String::from_utf8(v.to_vec())?)));
        }
        Ok(Value::Map(m))
    };
    match cmd {
        "list" => {
            let r = call(&mut s, "list", vec![])?;
            let items = field(&r, "items")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut rows: Vec<(String, String, String, String)> = items
                .iter()
                .filter_map(Value::as_map)
                .map(|i| {
                    (
                        shown(i, "title").to_string(),
                        shown(i, "username").to_string(),
                        short(shown(i, "id")).to_string(),
                        shown(i, "kind").to_string(),
                    )
                })
                .collect();
            rows.sort();
            for (title, user, id, kind) in &rows {
                let mark = if kind == "passkey" { " (passkey)" } else { "" };
                println!(
                    "{id}  {:<24} {}",
                    safe(&format!("{title}{mark}")),
                    safe(user)
                );
            }
            println!(
                "{} item{}",
                rows.len(),
                if rows.len() == 1 { "" } else { "s" }
            );
        }
        "get" => {
            let r = call(&mut s, "get", name()?)?;
            let mut fields: Vec<(&str, &str)> = field(&r, "fields")
                .and_then(Value::as_map)
                .into_iter()
                .flatten()
                .filter_map(|(k, v)| Some((k.as_text()?, v.as_text()?)))
                .collect();
            // like the direct path
            let rank = |k: &str| shown_fields().position(|n| n == k).unwrap_or(usize::MAX);
            fields.sort_by_key(|(k, _)| rank(k));
            for &(k, v) in &fields {
                let line = Zeroizing::new(match k {
                    "password" if !o.switches.contains("show") => {
                        "********  (--show to print)".into()
                    }
                    "totp" => code_line(v)?,
                    _ => safe(v),
                });
                println!("{k:<9} {}", *line);
            }
            for c in field(&r, "conflicts")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
            {
                println!(
                    "!! {} has concurrent values, write one over them",
                    safe(c.as_text().unwrap_or_default())
                );
            }
        }
        "totp" => {
            let r = call(&mut s, "totp", name()?)?;
            let left = field(&r, "left")
                .and_then(Value::as_integer)
                .map_or(0, i128::from);
            println!("{} ({left} s left)", shown(&r, "code"));
        }
        "add" => {
            let r = call(&mut s, "add", vec![(text("fields"), fields(given(o)?)?)])?;
            println!("added {}", short(shown(&r, "id")));
        }
        "edit" => {
            let mut args = name()?;
            args.push((text("fields"), fields(changes(o)?)?));
            call(&mut s, "edit", args)?;
            println!("changed");
        }
        "rm" => {
            call(&mut s, "rm", name()?)?;
            println!("removed");
        }
        "export" => {
            export_flags(o)?;
            // typed here, tacitd checks them before it asks for the PIN
            let (password, printed) = ask_password_and_keys()?;
            let keys = printed
                .iter()
                .map(|k| Value::Bytes(k.expose().to_vec()))
                .collect();
            let r = call(
                &mut s,
                "export",
                vec![
                    (text("password"), Value::Text(password.to_string())),
                    (text("printed"), Value::Array(keys)),
                ],
            )?;
            let vault = wire::sized::<16>(field(&r, "vault"))?;
            let records = field(&r, "items")
                .and_then(Value::as_array)
                .ok_or("tacitd sent no items")?
                .iter()
                .map(wire::item_in)
                .collect::<Res<Vec<_>>>()?;
            print_export(&vault, &records, o)?;
        }
        other => return Err(format!("{other} doesn't go through tacitd").into()),
    }
    Ok(())
}

// `tacitctl status`, `lock` and `log`: about the running tacitd, whatever folder it serves
pub fn control(cmd: &str) -> Res<()> {
    let mut s = UnixStream::connect(tacitd::socket_path()?).map_err(|_| "tacitd isn't running")?;
    mine(&s)?;
    let r = call(&mut s, cmd, vec![])?;
    if cmd == "log" {
        let now = crate::now();
        for l in field(&r, "lines")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(l) = l.as_map() else { continue };
            let time = field(l, "time")
                .and_then(Value::as_integer)
                .map_or(0, i128::from);
            let ago = (i128::from(now) - time).max(0);
            let when = match ago {
                0..60 => format!("{ago} s ago"),
                60..3600 => format!("{} min ago", ago / 60),
                3600..86400 => format!("{} h ago", ago / 3600),
                _ => format!("{} days ago", ago / 86400),
            };
            let detail = match field(l, "detail") {
                Some(Value::Text(d)) => safe(d),
                _ => "(sealed, can't open it)".into(),
            };
            println!(
                "{when:<12} {:<8} {:<14} {:<9} {detail}",
                safe(shown(l, "request")),
                safe(shown(l, "client")),
                safe(shown(l, "outcome"))
            );
        }
        return Ok(());
    }
    if cmd == "lock" {
        println!("locked, the next request asks for the PIN");
        return Ok(());
    }
    let left = field(&r, "session_left")
        .and_then(Value::as_integer)
        .map(i128::from)
        // run out, but not cleared by tacitd yet
        .filter(|&s| s > 0);
    let locked = field(&r, "locked") == Some(&Value::Bool(true));
    if field(&r, "paused") == Some(&Value::Bool(true)) {
        println!("paused, an admin command has the folder");
    }
    println!("vault   {}", shown(&r, "vault"));
    println!("device  {}", shown(&r, "device"));
    println!(
        "{}",
        match (locked, left) {
            (true, _) => "nothing open, the next request asks for the PIN".to_string(),
            (false, None) => "the list is open, passwords and passkeys ask for the PIN".to_string(),
            (false, Some(s)) => format!("open, a click per request for {} more min", (s + 59) / 60),
        }
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::safe;

    #[test]
    fn safe_shows_escapes_and_bidi_as_codes() {
        assert_eq!(
            safe("a\u{1b}[2J\tb\u{202e}\u{85}"),
            "a\\u{1b}[2J\\u{9}b\\u{202e}\\u{85}"
        );
    }
}
