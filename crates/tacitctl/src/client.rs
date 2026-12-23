// when tacitd is serving this folder, the everyday commands go through its socket (tacitd.md, Socket API) and it does the asking
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

use ciborium::value::Value;
use tacit_core::cbor;

use crate::{Opts, Res, code_line, device, given, hex};

const ORDER: [&str; 10] = [
    "title", "username", "url", "password", "totp", "notes", "rp", "display", "cred", "user",
];

pub const THROUGH_TACITD: [&str; 6] = ["list", "get", "totp", "add", "edit", "rm"];

fn text(s: &str) -> Value {
    Value::Text(s.into())
}

fn call(s: &mut UnixStream, op: &str, mut args: Vec<(Value, Value)>) -> Res<Vec<(Value, Value)>> {
    args.push((text("op"), text(op)));
    let body = cbor::encode(&Value::Map(args))?;
    s.write_all(&u32::try_from(body.len())?.to_be_bytes())?;
    s.write_all(&body)?;
    let mut len = [0u8; 4];
    s.read_exact(&mut len)?;
    let mut reply = vec![0u8; u32::from_be_bytes(len) as usize];
    s.read_exact(&mut reply)?;
    let reply = cbor::decode(&reply)?
        .into_map()
        .map_err(|_| "tacitd answered something that isn't a map")?;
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

// the socket, if a tacitd is up and serving this folder's vault as this device
pub fn tacitd_for(root: &Path) -> Res<Option<UnixStream>> {
    let Ok(mut s) = UnixStream::connect(tacitd::socket_path()?) else {
        return Ok(None);
    };
    let Ok((vault, me)) = device::ids(root) else {
        return Ok(None);
    };
    let st = call(&mut s, "status", vec![])?;
    let same = shown(&st, "vault") == hex(&vault) && shown(&st, "device") == hex(&me);
    Ok(same.then_some(s))
}

pub fn run(cmd: &str, o: &Opts, mut s: UnixStream) -> Res<()> {
    let name = || -> Res<Vec<(Value, Value)>> {
        Ok(vec![(
            text("name"),
            text(o.pos.get(1).ok_or("which one?")?),
        )])
    };
    let fields = || -> Res<Value> {
        let mut m = Vec::new();
        for (n, _, v) in given(o)? {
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
                    let id = shown(i, "id");
                    (
                        shown(i, "title").to_string(),
                        shown(i, "username").to_string(),
                        id.get(..8).unwrap_or(id).to_string(),
                        shown(i, "kind").to_string(),
                    )
                })
                .collect();
            rows.sort();
            for (title, user, id, kind) in &rows {
                let mark = if kind == "passkey" { " (passkey)" } else { "" };
                println!("{id}  {:<24} {user}", format!("{title}{mark}"));
            }
            println!(
                "{} item{}",
                rows.len(),
                if rows.len() == 1 { "" } else { "s" }
            );
        }
        "get" => {
            let r = call(&mut s, "get", name()?)?;
            let mut fields: Vec<(String, String)> = field(&r, "fields")
                .and_then(Value::as_map)
                .into_iter()
                .flatten()
                .filter_map(|(k, v)| Some((k.as_text()?.to_string(), v.as_text()?.to_string())))
                .collect();
            // a login's fields in the order part 2 lists them, as the direct path prints them
            let rank = |k: &str| ORDER.iter().position(|o| *o == k).unwrap_or(ORDER.len());
            fields.sort_by_key(|(k, _)| rank(k));
            for (k, v) in &fields {
                let (k, v) = (k.as_str(), v.as_str());
                let v = match k {
                    "password" if !o.switches.contains("show") => {
                        "********  (--show to print)".into()
                    }
                    "totp" => code_line(v)?,
                    _ => v.to_string(),
                };
                println!("{k:<9} {v}");
            }
            for c in field(&r, "conflicts")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
            {
                println!(
                    "!! {} has concurrent values, write one over them",
                    c.as_text().unwrap_or_default()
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
            let r = call(&mut s, "add", vec![(text("fields"), fields()?)])?;
            println!("added {}", shown(&r, "id").get(..8).unwrap_or_default());
        }
        "edit" => {
            let mut args = name()?;
            args.push((text("fields"), fields()?));
            call(&mut s, "edit", args)?;
            println!("changed");
        }
        _ => {
            call(&mut s, "rm", name()?)?;
            println!("removed");
        }
    }
    Ok(())
}
