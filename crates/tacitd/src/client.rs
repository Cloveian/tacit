// the other end of the socket (tacitd.md, Socket API), for tacitctl and the panel
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use ciborium::value::Value;
use tacit_core::cbor;

pub use crate::wire::field;
use crate::{ALREADY_PAUSED, Res, device, hex, wire};

pub fn text(s: &str) -> Value {
    Value::Text(s.into())
}

// a reply can hold a password, so it's wiped when it goes
pub struct Reply(Vec<(Value, Value)>);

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

pub fn call(s: &mut UnixStream, op: &str, mut args: Vec<(Value, Value)>) -> Res<Reply> {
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

pub fn shown<'a>(m: &'a [(Value, Value)], name: &str) -> &'a str {
    field(m, name).and_then(Value::as_text).unwrap_or_default()
}

// site or program text made safe to show, in a terminal or the panel: a control char (an escape that rewrites the screen or sets the clipbaord) or a bidi override that reorders what follows shows as its code
// sized up front, it can be a password
pub fn safe(s: &str) -> String {
    let hidden = |c: char| c.is_control() || crate::bidi(c);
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

// logins only go to a tacitd running as you, whatever a wrongly set XDG_RUNTIME_DIR points at
fn mine(s: &UnixStream) -> Res<()> {
    if crate::peer(s).is_some_and(|c| c.uid == crate::my_uid()) {
        Ok(())
    } else {
        Err("what answers on the tacitd socket isn't running as you".into())
    }
}

// tacitd's socket if one is up and running as you, whatever folder it serves
pub fn connect() -> Res<Option<UnixStream>> {
    // no XDG_RUNTIME_DIR (ssh, a container) means no tacitd either
    let Ok(path) = crate::socket_path() else {
        return Ok(None);
    };
    let Ok(s) = UnixStream::connect(path) else {
        return Ok(None);
    };
    mine(&s)?;
    Ok(Some(s))
}

// the socket, if a tacitd is up and serving this folder's vault as this device
pub fn tacitd_for(root: &Path) -> Res<Option<UnixStream>> {
    let Ok((vault, me)) = device::ids(root) else {
        return Ok(None);
    };
    let Some(mut s) = connect()? else {
        return Ok(None);
    };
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
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        match call(&mut s, "pause", vec![]) {
            Ok(_) => return Ok(Some(s)),
            Err(e) if e.to_string().ends_with(ALREADY_PAUSED) && Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(e) => return Err(e),
        }
    }
}
