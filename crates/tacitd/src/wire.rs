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
    let body = Zeroizing::new(cbor::encode(v)?);
    s.write_all(&u32::try_from(body.len())?.to_be_bytes())?;
    s.write_all(&body)?;
    Ok(())
}

fn field<'a>(m: &'a [(Value, Value)], name: &str) -> Option<&'a Value> {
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
