// the socket's messages (tacitd.md, Socket API): a 4-byte big-endian length, then that much canonical CBOR
use std::io::{self, Read, Write};

use ciborium::value::Value;
use tacit_core::cbor;
use tacit_core::entry::EntryId;
use tacit_core::vault::{Field, Record};
use zeroize::Zeroizing;

use crate::Res;

const MAX: usize = 1 << 20;

// None when the other side closed between messages. a message can carry a password either way, so both ends wipe it
pub fn read(s: &mut impl Read) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut len = [0u8; 4];
    match s.read_exact(&mut len) {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        r => r?,
    }
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX {
        return Err(io::Error::other("message over 1 MiB"));
    }
    let mut body = Zeroizing::new(vec![0u8; len]);
    s.read_exact(&mut body)?;
    Ok(Some(body))
}

pub fn write(s: &mut impl Write, v: &Value) -> Res<()> {
    send(s, &Zeroizing::new(cbor::encode(v)?))
}

// one message already encoded
pub fn send(s: &mut impl Write, body: &[u8]) -> Res<()> {
    s.write_all(&u32::try_from(body.len())?.to_be_bytes())?;
    s.write_all(body)?;
    Ok(())
}

// a reply's items go in parts of about this much, under MAX with the rest of a part around them
const PART: usize = 512 * 1024;
// all the parts of one reply together, for tacitctl
const MAX_REPLY: usize = 64 << 20;

fn wipe_all(vs: &mut [Value]) {
    vs.iter_mut().for_each(cbor::wipe);
}

// a reply encoded as the messages it goes out in: one when it fits, otherwise parts cut from its items
pub fn parts(mut reply: Value) -> Res<Vec<Zeroizing<Vec<u8>>>> {
    let got = match cbor::encode(&reply) {
        Ok(body) => Ok(vec![Zeroizing::new(body)]),
        Err(_) => split(&mut reply).and_then(|mut ps| {
            // a part can still be over MAX, an item near it alone or a big rest in the last one
            let bodies: Result<Vec<_>, _> = ps
                .iter()
                .map(|p| cbor::encode(p).map(Zeroizing::new))
                .collect();
            wipe_all(&mut ps);
            Ok(bodies?)
        }),
    };
    cbor::wipe(&mut reply);
    got
}

fn split(reply: &mut Value) -> Res<Vec<Value>> {
    let Value::Map(pairs) = &mut *reply else {
        return Err("a reply over 1 MiB that isn't a map".into());
    };
    let Some((_, Value::Array(items))) =
        pairs.iter_mut().find(|(k, _)| k.as_text() == Some("items"))
    else {
        return Err("a reply over 1 MiB with no items list to split".into());
    };
    // sized before anything moves, so an error leaves it all in the reply for parts to wipe
    let sizes: Result<Vec<_>, _> = items
        .iter()
        .map(|i| cbor::encode(i).map(|b| Zeroizing::new(b).len()))
        .collect();
    let sizes = sizes?;
    let mut out = Vec::new();
    let mut chunk = Vec::new();
    let mut size = 0;
    for (item, n) in std::mem::take(items).into_iter().zip(sizes) {
        if !chunk.is_empty() && size + n > PART {
            out.push(Value::Map(vec![
                (Value::Text("ok".into()), Value::Bool(true)),
                (
                    Value::Text("items".into()),
                    Value::Array(std::mem::take(&mut chunk)),
                ),
                (Value::Text("more".into()), Value::Bool(true)),
            ]));
            size = 0;
        }
        size += n;
        chunk.push(item);
    }
    *items = chunk;
    pairs.push((Value::Text("more".into()), Value::Bool(false)));
    out.push(std::mem::replace(reply, Value::Null));
    Ok(out)
}

fn take(pairs: &mut Vec<(Value, Value)>, name: &str) -> Option<Value> {
    let at = pairs.iter().position(|(k, _)| k.as_text() == Some(name))?;
    Some(pairs.remove(at).1)
}

// one reply, its parts put back together. None when the other side closed first
pub fn read_reply(s: &mut impl Read) -> Res<Option<Value>> {
    let mut items = Vec::new();
    let got = gather(s, &mut items);
    // empty unless it failed partway
    wipe_all(&mut items);
    got
}

fn gather(s: &mut impl Read, items: &mut Vec<Value>) -> Res<Option<Value>> {
    let mut total = 0;
    loop {
        let first = total == 0;
        let Some(body) = read(s)? else {
            return if first {
                Ok(None)
            } else {
                Err("tacitd hung up partway through a reply".into())
            };
        };
        total += body.len();
        if total > MAX_REPLY {
            return Err("a reply over 64 MiB".into());
        }
        let mut reply = cbor::decode(&body)?;
        let Value::Map(pairs) = &mut reply else {
            if first {
                return Ok(Some(reply));
            }
            cbor::wipe(&mut reply);
            return Err("a reply's part that isn't a map".into());
        };
        let more = match take(pairs, "more") {
            // in one message, as it came
            None if first => return Ok(Some(reply)),
            Some(Value::Bool(more)) => more,
            _ => {
                cbor::wipe(&mut reply);
                return Err("a reply's part with no \"more\"".into());
            }
        };
        match take(pairs, "items") {
            Some(Value::Array(mut v)) => items.append(&mut v),
            Some(mut other) => {
                cbor::wipe(&mut other);
                cbor::wipe(&mut reply);
                return Err("a reply's items aren't a list".into());
            }
            None => {}
        }
        if !more {
            pairs.push((
                Value::Text("items".into()),
                Value::Array(std::mem::take(items)),
            ));
            return Ok(Some(reply));
        }
        cbor::wipe(&mut reply);
    }
}

pub fn field<'a>(m: &'a [(Value, Value)], name: &str) -> Option<&'a Value> {
    m.iter()
        .find(|(k, _)| k.as_text() == Some(name))
        .map(|(_, v)| v)
}

pub fn sized<const N: usize>(v: Option<&Value>) -> Res<[u8; N]> {
    v.and_then(Value::as_bytes)
        .and_then(|b| <[u8; N]>::try_from(b.as_slice()).ok())
        .ok_or_else(|| format!("tacitd sent something that isn't {N} bytes").into())
}

// one item of an `export` reply: every value as bytes, each of a conflict's too, and what the vault knows is off about it
pub fn item_out(id: &EntryId, r: &Record) -> Value {
    let text = |s: &str| Value::Text(s.into());
    let texts = |v: &[String]| Value::Array(v.iter().map(|s| text(s)).collect());
    let pair = |name: &str, b: &[u8]| Value::Array(vec![text(name), Value::Bytes(b.to_vec())]);
    Value::Map(vec![
        (text("id"), Value::Bytes(id.to_vec())),
        (
            text("fields"),
            Value::Array(r.fields.iter().map(|f| pair(&f.name, &f.plain)).collect()),
        ),
        (text("conflicts"), texts(&r.conflicts)),
        (text("delete_vs_edit"), Value::Bool(r.delete_vs_edit)),
        (text("unreadable"), texts(&r.unreadable)),
        (
            text("reused"),
            Value::Array(r.reused.iter().map(|(f, dev)| pair(f, dev)).collect()),
        ),
    ])
}

// item_out read back into the Record the direct path exports
pub fn item_in(v: &Value) -> Res<(EntryId, Record)> {
    let m = v.as_map().ok_or("an exported item isn't a map")?;
    let list = |name: &str| -> Res<&Vec<Value>> {
        Ok(field(m, name)
            .and_then(Value::as_array)
            .ok_or(format!("an exported item has no {name}"))?)
    };
    let texts = |name: &str| -> Res<Vec<String>> {
        list(name)?
            .iter()
            .map(|t| {
                t.as_text()
                    .map(str::to_string)
                    .ok_or_else(|| format!("{name} isn't text").into())
            })
            .collect()
    };
    let fields = list("fields")?
        .iter()
        .map(|f| match f.as_array().map(Vec::as_slice) {
            Some([Value::Text(name), Value::Bytes(plain)]) => Ok(Field {
                name: name.clone(),
                plain: Zeroizing::new(plain.clone()),
            }),
            _ => Err("an exported field isn't [name, bytes]".into()),
        })
        .collect::<Res<Vec<_>>>()?;
    let reused = list("reused")?
        .iter()
        .map(|f| match f.as_array().map(Vec::as_slice) {
            Some([Value::Text(name), dev]) => Ok((name.clone(), sized::<16>(Some(dev))?)),
            _ => Err("a reused field isn't [name, device]".into()),
        })
        .collect::<Res<Vec<_>>>()?;
    let record = Record {
        fields,
        conflicts: texts("conflicts")?,
        delete_vs_edit: field(m, "delete_vs_edit") == Some(&Value::Bool(true)),
        unreadable: texts("unreadable")?,
        reused,
    };
    Ok((sized::<16>(field(m, "id"))?, record))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(s: &str) -> Value {
        Value::Text(s.into())
    }

    fn big(n: usize) -> Value {
        let items = (0..n)
            .map(|i| {
                Value::Map(vec![
                    (text("n"), Value::from(i as u64)),
                    (text("b"), Value::Bytes(vec![7; 1000])),
                ])
            })
            .collect();
        Value::Map(vec![
            (text("ok"), Value::Bool(true)),
            (text("vault"), Value::Bytes(vec![3; 16])),
            (text("items"), Value::Array(items)),
        ])
    }

    #[test]
    fn a_reply_over_a_message_goes_in_parts_and_reads_back_whole() {
        let small = big(3);
        let one = parts(small.clone()).unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!(*one[0], cbor::encode(&small).unwrap());
        let mut wire = Vec::new();
        send(&mut wire, &one[0]).unwrap();
        let back = read_reply(&mut wire.as_slice()).unwrap().unwrap();
        assert_eq!(cbor::encode(&back).unwrap(), *one[0]);
        let ps = parts(big(3000)).unwrap();
        assert!(ps.len() > 4, "{}", ps.len());
        let mut wire = Vec::new();
        for (i, p) in ps.iter().enumerate() {
            let p = cbor::decode(p).unwrap();
            let m = p.as_map().unwrap();
            let last = i == ps.len() - 1;
            assert_eq!(field(m, "more"), Some(&Value::Bool(!last)));
            assert_eq!(field(m, "vault").is_some(), last);
            write(&mut wire, &p).unwrap();
        }
        let back = read_reply(&mut wire.as_slice()).unwrap().unwrap();
        let m = back.as_map().unwrap();
        assert!(field(m, "more").is_none());
        assert_eq!(field(m, "vault"), Some(&Value::Bytes(vec![3; 16])));
        let items = field(m, "items").and_then(Value::as_array).unwrap();
        assert_eq!(items.len(), 3000);
        assert!(
            items
                .iter()
                .enumerate()
                .all(|(i, it)| field(it.as_map().unwrap(), "n") == Some(&Value::from(i as u64)))
        );
        // cut off after the first part
        let mut first = Vec::new();
        send(&mut first, &ps[0]).unwrap();
        assert!(read_reply(&mut first.as_slice()).is_err());
        // a part, then a message that isn't one
        write(&mut first, &small).unwrap();
        assert!(read_reply(&mut first.as_slice()).is_err());
        // one item over a message can't be cut, and one just under it doesn't fit a part
        for n in [MAX + 1, MAX - 5] {
            let huge = Value::Map(vec![
                (text("ok"), Value::Bool(true)),
                (text("items"), Value::Array(vec![Value::Bytes(vec![0; n])])),
            ]);
            assert!(parts(huge).is_err(), "{n}");
        }
    }

    #[test]
    fn an_exported_item_reads_back_as_the_same_record() {
        let field = |name: &str, v: &[u8]| Field {
            name: name.into(),
            plain: Zeroizing::new(v.to_vec()),
        };
        let r = Record {
            fields: vec![
                field("title", b"bank"),
                field("password", b"a"),
                field("password", &[0xff, 0]),
            ],
            conflicts: vec!["password".into()],
            delete_vs_edit: true,
            unreadable: vec!["notes".into()],
            reused: vec![("title".into(), [9; 16])],
        };
        let (id, back) = item_in(&item_out(&[3; 16], &r)).unwrap();
        assert_eq!(id, [3; 16]);
        let named = |r: &Record| -> Vec<(String, Vec<u8>)> {
            r.fields
                .iter()
                .map(|f| (f.name.clone(), f.plain.to_vec()))
                .collect()
        };
        assert_eq!(named(&back), named(&r));
        assert_eq!(back.conflicts, r.conflicts);
        assert_eq!(back.delete_vs_edit, r.delete_vs_edit);
        assert_eq!(back.unreadable, r.unreadable);
        assert_eq!(back.reused, r.reused);
    }
}
