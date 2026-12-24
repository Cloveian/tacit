// the socket's requests (tacitd.md, Socket API), each a map with "op", each answered with "ok"
use ciborium::value::Value;
use rand_core::Rng;
use tacit_core::cbor;
use tacit_core::entry::EntryId;
use tacit_core::login::FIELDS;
use tacit_core::passkey::Passkey;
use tacit_core::secret::Secret;
use tacit_core::totp;
use tacit_core::vault::Record;
use tacitd::opening::{Open, recovered_chain, save};
use tacitd::rng::SysRng;
use tacitd::wire;
use tacitd::{device, hex, label, now};
use zeroize::Zeroizing;

use crate::prompt::Prompter;
use crate::session::{Daemon, Stop, clean};

// a login field from the socket: its name, the key it goes under, the value
type Given = (&'static str, tacit_core::keys::KeyKind, Zeroizing<Vec<u8>>);

fn text(s: &str) -> Value {
    Value::Text(s.into())
}

fn ok(mut pairs: Vec<(Value, Value)>) -> Value {
    pairs.push((text("ok"), Value::Bool(true)));
    Value::Map(pairs)
}

fn failed(why: String) -> Value {
    Value::Map(vec![
        (text("ok"), Value::Bool(false)),
        (text("err"), Value::Text(why)),
    ])
}

fn arg<'a>(req: &'a Value, name: &str) -> Option<&'a Value> {
    req.as_map()?
        .iter()
        .find(|(k, _)| k.as_text() == Some(name))
        .map(|(_, v)| v)
}

fn arg_text<'a>(req: &'a Value, name: &str) -> Result<&'a str, Stop> {
    arg(req, name)
        .and_then(Value::as_text)
        .ok_or_else(|| Stop::Said(format!("no {name}")))
}

fn find(o: &Open, name: &str) -> Result<(EntryId, Record), Stop> {
    let lower = name.to_lowercase();
    let mut hits = Vec::new();
    for id in o.vault.ids() {
        let Some(r) = o.vault.get(&id)? else { continue };
        let by_id = name.len() >= 4 && hex(&id).starts_with(&lower);
        if by_id || label(&r).1.eq_ignore_ascii_case(name) {
            hits.push((id, r));
        }
    }
    match (hits.pop(), hits.is_empty()) {
        (Some(hit), true) => Ok(hit),
        (None, _) => Err(Stop::Said(format!("nothing called {name}"))),
        (Some(_), false) => Err(Stop::Said(
            "several items match, use the id from `list`".into(),
        )),
    }
}

// login fields only, each checked against what part 2 lets it hold
fn given(req: &Value) -> Result<Vec<Given>, Stop> {
    let Some(Value::Map(pairs)) = arg(req, "fields") else {
        return Err(Stop::Said("no fields".into()));
    };
    let mut out = Vec::new();
    for (k, v) in pairs {
        let (Some(name), Some(value)) = (k.as_text(), v.as_text()) else {
            return Err(Stop::Said("fields are text".into()));
        };
        let Some((name, kind)) = FIELDS.iter().find(|(f, _)| *f == name) else {
            return Err(Stop::Said(format!("a login has no field {name}")));
        };
        if *name == "totp" {
            totp::code(&totp::seed_from_base32(value)?, totp::DEFAULT, 0)?;
        }
        out.push((*name, *kind, Zeroizing::new(value.as_bytes().to_vec())));
    }
    Ok(out)
}

fn put(o: &mut Open, id: EntryId, fields: &[Given]) -> Result<(), Stop> {
    let refs: Vec<_> = fields
        .iter()
        .map(|(n, k, v)| (*n, *k, v.as_slice()))
        .collect();
    let e = o.vault.put(id, &refs, &mut SysRng)?;
    save(o, &e)?;
    Ok(())
}

// `client` is the name of the program on the other end of the socket, for the request log
pub fn handle<P: Prompter>(d: &mut Daemon<P>, req: &Value, client: &str) -> Value {
    d.expire();
    let op = arg_text(req, "op").unwrap_or("?").to_string();
    let detail = arg_text(req, "name")
        .map(str::to_string)
        .unwrap_or_else(|_| {
            arg(req, "fields")
                .and_then(|f| arg(f, "title"))
                .and_then(Value::as_text)
                .unwrap_or_default()
                .to_string()
        });
    d.set_origin(crate::session::Origin::Socket);
    let got = run(d, req, client);
    // status and log are asked all the time and open nothing
    if !matches!(op.as_str(), "status" | "log") {
        let outcome = got.as_ref().map_or_else(Stop::outcome, |_| "ok");
        d.note(&op, client, outcome, &detail);
    }
    match got {
        Ok(v) => v,
        Err(stop) => failed(stop.text()),
    }
}

fn run<P: Prompter>(d: &mut Daemon<P>, req: &Value, client: &str) -> Result<Value, Stop> {
    let op = arg_text(req, "op")?;
    match op {
        "status" => {
            let (vault, device) = device::ids(&d.root)?;
            let left = d
                .session_left()
                .map_or(Value::Null, |l| Value::Integer(l.as_secs().into()));
            Ok(ok(vec![
                (text("locked"), Value::Bool(!d.index_open())),
                (text("vault"), Value::Text(hex(&vault))),
                (text("device"), Value::Text(hex(&device))),
                (text("session_left"), left),
            ]))
        }
        "lock" => {
            d.lock();
            Ok(ok(vec![]))
        }
        "log" => {
            let lines = d
                .log_lines(200)
                .into_iter()
                .map(|l| {
                    Value::Map(vec![
                        (text("time"), Value::Integer(l.time.into())),
                        (text("request"), Value::Text(l.request)),
                        (text("client"), Value::Text(l.client)),
                        (text("outcome"), Value::Text(l.outcome)),
                        (text("detail"), l.detail.map_or(Value::Null, Value::Text)),
                    ])
                })
                .collect();
            Ok(ok(vec![(text("lines"), Value::Array(lines))]))
        }
        "list" => {
            let fresh =
                d.for_index("Unlock Tacit to list what is in it.\n\nEnter your Tacit PIN.")?;
            let o = d.open_index(fresh.as_ref())?;
            let mut items = Vec::new();
            for id in o.vault.ids() {
                let Some(r) = o.vault.get(&id)? else { continue };
                let (is_passkey, title, username) = label(&r);
                items.push(Value::Map(vec![
                    (text("id"), Value::Text(hex(&id))),
                    (
                        text("kind"),
                        text(if is_passkey { "passkey" } else { "login" }),
                    ),
                    (text("title"), Value::Text(title)),
                    (text("username"), Value::Text(username)),
                ]));
            }
            Ok(ok(vec![(text("items"), Value::Array(items))]))
        }
        "get" | "totp" | "edit" | "rm" => {
            let name = arg_text(req, "name")?;
            let what = match op {
                "get" => "Show",
                "totp" => "Show a code for",
                "edit" => "Change",
                _ => "Delete",
            };
            // checked before the PIN or click
            let edits = if op == "edit" { given(req)? } else { vec![] };
            if op == "edit" && edits.is_empty() {
                return Err(Stop::Said("nothing to change".into()));
            }
            // item found from the index first, so the prompt names what it gives away
            let by_pin = d.for_index(
                "Unlock Tacit to look an item up for a program.\n\nEnter your Tacit PIN.",
            )?;
            let (id, title_line) = {
                let o = d.open_index(by_pin.as_ref())?;
                let (id, r) = find(&o, name)?;
                let (_, title, user) = label(&r);
                let user = if user.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", clean(&user, 64))
                };
                (id, format!("{}{user}", clean(&title, 64)))
            };
            let changes = edits
                .iter()
                .map(|(n, _, _)| *n)
                .collect::<Vec<_>>()
                .join(", ");
            let desc = match op {
                "edit" => format!(
                    "{what} {title_line}: {changes}?\n\n{} asked tacitd to.",
                    clean(client, 32)
                ),
                _ => format!(
                    "{what} {title_line}?\n\n{} asked tacitd for it.",
                    clean(client, 32)
                ),
            };
            // a PIN just for the lookup isn't consent to what follows, that still gets its own prompt naming the item
            drop(by_pin);
            let fresh = d.for_session(&desc)?;
            let mut o = d.open(fresh.as_ref())?;
            let r = o
                .vault
                .get(&id)?
                .ok_or_else(|| Stop::Said(format!("{name} went away")))?;
            match op {
                "get" => {
                    let mut fields = Vec::new();
                    let passkey = Passkey::from_fields(&r.fields).is_some();
                    for f in &r.fields {
                        if f.name == "key"
                            || fields
                                .iter()
                                .any(|(k, _): &(Value, Value)| k.as_text() == Some(&f.name))
                        {
                            continue;
                        }
                        let shown = if passkey && (f.name == "cred" || f.name == "user") {
                            hex(&f.plain)
                        } else {
                            String::from_utf8_lossy(&f.plain).into_owned()
                        };
                        fields.push((Value::Text(f.name.clone()), Value::Text(shown)));
                    }
                    let conflicts = r.conflicts.iter().map(|c| Value::Text(c.clone())).collect();
                    Ok(ok(vec![
                        (text("fields"), Value::Map(fields)),
                        (text("conflicts"), Value::Array(conflicts)),
                    ]))
                }
                "totp" => {
                    // read in place, a copy would be one more to wipe
                    let seed = r
                        .fields
                        .iter()
                        .find(|f| f.name == "totp")
                        .ok_or_else(|| Stop::Said(format!("{name} has no TOTP secret")))?;
                    let seed = std::str::from_utf8(&seed.plain)
                        .map_err(|_| Stop::Said(format!("{name}'s TOTP secret isn't text")))?;
                    let t = now();
                    let code = totp::code(&totp::seed_from_base32(seed)?, totp::DEFAULT, t)?;
                    Ok(ok(vec![
                        (text("code"), Value::Text(code)),
                        (
                            text("left"),
                            Value::Integer(totp::remaining(totp::DEFAULT, t).into()),
                        ),
                    ]))
                }
                "edit" => {
                    if Passkey::from_fields(&r.fields).is_some() {
                        return Err(Stop::Said(
                            "passkeys are only changed through the browser".into(),
                        ));
                    }
                    put(&mut o, id, &edits)?;
                    Ok(ok(vec![]))
                }
                _ => {
                    let e = o.vault.delete(id)?;
                    save(&o, &e)?;
                    Ok(ok(vec![]))
                }
            }
        }
        "add" => {
            let fields = given(req)?;
            if !fields
                .iter()
                .any(|(n, _, v)| *n == "title" && !v.is_empty())
            {
                return Err(Stop::Said("a login needs a title".into()));
            }
            let title_of = fields
                .iter()
                .find(|(n, _, _)| *n == "title")
                .map(|(_, _, v)| String::from_utf8_lossy(v).into_owned())
                .unwrap_or_default();
            let fresh = d.for_session(&format!(
                "Add the login {}?\n\n{} asked tacitd to.",
                clean(&title_of, 64),
                clean(client, 32)
            ))?;
            let mut o = d.open(fresh.as_ref())?;
            let mut id = [0u8; 16];
            SysRng.fill_bytes(&mut id);
            put(&mut o, id, &fields)?;
            Ok(ok(vec![(text("id"), Value::Text(hex(&id)))]))
        }
        "export" => export(d, req, client),
        _ => Err(Stop::Said(format!("no op {op}"))),
    }
}

// an admin action like `tacitctl export`: the password and both recovery keys (from the terminal, tacitd can't ask
// for 48 words) have to open the recovery slot, then a fresh PIN even with the session open. tacitctl writes the file
fn export<P: Prompter>(d: &mut Daemon<P>, req: &Value, client: &str) -> Result<Value, Stop> {
    let password = arg_text(req, "password")?;
    let printed = arg(req, "printed")
        .and_then(Value::as_array)
        .ok_or_else(|| Stop::Said("no recovery keys".into()))?
        .iter()
        .map(|k| {
            k.as_bytes()
                .filter(|b| b.len() == 32)
                .map(|b| Secret::<32>::build(|s| s.copy_from_slice(b)))
        })
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| Stop::Said("a recovery key is 32 bytes".into()))?;
    // each try costs an Argon2 run that holds up every other request, so they count against the socket's prompts
    if !d.within_limit(crate::session::Origin::Socket) {
        return Err(Stop::Limited(
            "too many requests from programs on the socket in the last minute, try again in a minute (the rate limit)"
                .into(),
        ));
    }
    // before any prompt, so a program without them can't make one appear
    recovered_chain(&d.root, password.as_bytes(), &printed, false).map_err(|_| {
        Stop::Said(
            "exporting needs the vault password and both recovery keys, and these don't open it"
                .into(),
        )
    })?;
    let fresh = d.ask_pin(&format!(
        "Export everything in Tacit, passwords and passkey keys included?\n\n{} asked tacitd to, with the vault password and both recovery keys. Enter your Tacit PIN.",
        clean(client, 32)
    ))?;
    let o = d.open(Some(&fresh))?;
    let mut items = Vec::new();
    for id in o.vault.ids() {
        match o.vault.get(&id) {
            Ok(Some(r)) => items.push(wire::item_out(&id, &r)),
            Ok(None) => {}
            Err(e) => {
                items.iter_mut().for_each(cbor::wipe);
                return Err(e.into());
            }
        }
    }
    let mut reply = ok(vec![
        (text("vault"), Value::Bytes(o.vault.id().to_vec())),
        (text("items"), Value::Array(items)),
    ]);
    // the socket's 1 MiB, said here rather than as a hang-up. in parts later (todo)
    if let Err(e) = cbor::encode(&reply).map(Zeroizing::new) {
        cbor::wipe(&mut reply);
        return Err(Stop::Said(format!(
            "the export doesn't fit in one socket message ({e}), stop tacitd and run tacitctl export"
        )));
    }
    Ok(reply)
}
