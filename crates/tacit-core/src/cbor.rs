// deterministic CBOR (RFC 8949 4.2.1), the only place vault objects get read or made
use ciborium::value::Value;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};

pub const MAX_OBJECT: usize = 1 << 20;
const MAX_DEPTH: usize = 16;

// a writer that only counts
struct Count(usize);

impl std::io::Write for Count {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0 += b.len();
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// a value that held a secret (a password going over tacitd's socket), overwritten before it's dropped
pub fn wipe(v: &mut Value) {
    match v {
        Value::Text(s) => s.zeroize(),
        Value::Bytes(b) => b.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe),
        Value::Map(pairs) => pairs.iter_mut().for_each(|(k, v)| {
            wipe(k);
            wipe(v);
        }),
        Value::Tag(_, inner) => wipe(inner),
        _ => {}
    }
}

pub fn decode(bytes: &[u8]) -> Result<Value> {
    if bytes.len() > MAX_OBJECT {
        return Err(Error::Limit("object over 1 MiB"));
    }
    let mut rest = bytes;
    let mut v: Value = ciborium::de::from_reader_with_recursion_limit(&mut rest, MAX_DEPTH)
        .map_err(|_| Error::Malformed("cbor"))?;
    let refused = if !rest.is_empty() {
        Some(Error::Malformed("trailing bytes"))
    } else {
        // ciborium takes long ints, indefinite lengths, unsorted maps and undefined
        match encode(&v).map(Zeroizing::new) {
            Ok(e) if *e == bytes => None,
            Ok(_) => Some(Error::Malformed("not the canonical encoding")),
            Err(e) => Some(e),
        }
    };
    // refused still holds whatever was sent, a password too
    if let Some(e) = refused {
        wipe(&mut v);
        return Err(e);
    }
    Ok(v)
}

// map keys come out sorted, so callers build maps in any order
// a secret in v ends up only where the caller keeps it
pub fn encode(v: &Value) -> Result<Vec<u8>> {
    let mut c = canon(v, 0)?;
    let got = write_sized(&c);
    wipe(&mut c);
    got
}

// counted first, a Vec that grows frees its old buffer unwiped
fn write_sized(c: &Value) -> Result<Vec<u8>> {
    let mut size = Count(0);
    ciborium::ser::into_writer(c, &mut size).map_err(|_| Error::Malformed("cbor encode"))?;
    if size.0 > MAX_OBJECT {
        return Err(Error::Limit("object over 1 MiB"));
    }
    let mut out = Vec::with_capacity(size.0);
    ciborium::ser::into_writer(c, &mut out).map_err(|_| Error::Malformed("cbor encode"))?;
    Ok(out)
}

// the copy so far, when it stops partway (a float, a duplicate key) with a secret already in it
fn wiped<'a, T>(copied: impl IntoIterator<Item = &'a mut Value>, e: Error) -> Result<T> {
    copied.into_iter().for_each(wipe);
    Err(e)
}

fn canon(v: &Value, depth: usize) -> Result<Value> {
    match v {
        Value::Float(_) => Err(Error::Malformed("float")),
        Value::Tag(..) => Err(Error::Malformed("tag")),
        Value::Array(items) => {
            if depth >= MAX_DEPTH {
                return Err(Error::Limit("nesting over 16"));
            }
            let mut out = Vec::with_capacity(items.len());
            for i in items {
                match canon(i, depth + 1) {
                    Ok(c) => out.push(c),
                    Err(e) => return wiped(&mut out, e),
                }
            }
            Ok(Value::Array(out))
        }
        Value::Map(pairs) => {
            if depth >= MAX_DEPTH {
                return Err(Error::Limit("nesting over 16"));
            }
            let mut keyed = Vec::with_capacity(pairs.len());
            if let Err(e) = canon_pairs(pairs, depth, &mut keyed) {
                return wiped(keyed.iter_mut().flat_map(|(_, k, v)| [k, v]), e);
            }
            Ok(Value::Map(
                keyed.into_iter().map(|(_, k, v)| (k, v)).collect(),
            ))
        }
        other => Ok(other.clone()),
    }
}

// sorted by encoded key, into the caller's Vec so a refusal partway can still be wiped
fn canon_pairs(
    pairs: &[(Value, Value)],
    depth: usize,
    keyed: &mut Vec<(Vec<u8>, Value, Value)>,
) -> Result<()> {
    for (k, val) in pairs {
        if !matches!(k, Value::Text(_)) {
            return Err(Error::Malformed("map key isn't text"));
        }
        let mut kb = Vec::new();
        ciborium::ser::into_writer(k, &mut kb).map_err(|_| Error::Malformed("cbor encode"))?;
        let c = canon(val, depth + 1)?;
        keyed.push((kb, k.clone(), c));
    }
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    if keyed.windows(2).any(|w| matches!(w, [a, b] if a.0 == b.0)) {
        return Err(Error::Malformed("duplicate map key"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::unhex as h;

    fn text(s: &str) -> Value {
        Value::Text(s.into())
    }

    // RFC 8949 appendix A, the ones inside the subset
    #[test]
    fn rfc_vectors_round_trip() {
        for hex in [
            "00",
            "17",
            "1818",
            "18ff",
            "190100",
            "19ffff",
            "1a00010000",
            "1affffffff",
            "1b0000000100000000",
            "1bffffffffffffffff",
            "20",
            "37",
            "3818",
            "40",
            "4401020304",
            "60",
            "6161",
            "80",
            "83010203",
            "a0",
            "a26161016162820203",
            "f4",
            "f5",
            "f6",
        ] {
            let bytes = h(hex);
            assert_eq!(encode(&decode(&bytes).unwrap()).unwrap(), bytes, "{hex}");
        }
    }

    #[test]
    fn rejects_what_isnt_canonical() {
        for (why, hex) in [
            ("int in 2 bytes", "1801"),
            ("int in 5 bytes", "1a00000001"),
            ("indefinite array", "9f01ff"),
            ("indefinite text", "7f6161ff"),
            ("tag", "c060"),
            ("float", "f93e00"),
            ("undefined", "f7"),
            ("simple 16", "f0"),
            ("keys unsorted", "a262626201616102"),
            ("duplicate key", "a2616101616102"),
            ("trailing byte", "0102"),
            ("int key", "a10101"),
            ("bytes key", "a1410001"),
            ("huge length, no data", "5bffffffffffffffff"),
            ("empty", ""),
            ("key length in 2 bytes", "a178016101"),
            ("invalid utf-8 text", "62c328"),
            ("overlong utf-8 text", "62c080"),
            ("bignum for a small int", "c24101"),
            ("huge array length, no data", "9bffffffffffffffff"),
            ("huge map length, no data", "bbffffffffffffffff"),
        ] {
            assert!(decode(&h(hex)).is_err(), "{why}");
        }
    }

    #[test]
    fn nesting_stops_at_16() {
        let mut ok = vec![0x81; 16];
        ok.push(0x01);
        assert!(decode(&ok).is_ok());
        let mut deep = vec![0x81; 17];
        deep.push(0x01);
        assert!(decode(&deep).is_err());
        // maps count the same, a{"a": ...} nested
        let mut maps = [0xa1, 0x61, 0x61].repeat(16);
        maps.push(0x01);
        assert!(decode(&maps).is_ok());
        let mut maps = [0xa1, 0x61, 0x61].repeat(17);
        maps.push(0x01);
        assert!(decode(&maps).is_err());
    }

    #[test]
    fn size_limit_is_checked_first() {
        let big = vec![0u8; MAX_OBJECT + 1];
        assert_eq!(decode(&big), Err(Error::Limit("object over 1 MiB")));
    }

    // xorshift so its the same every run, no rand dependency
    #[test]
    fn mutated_input_never_panics_and_accepts_only_canonical() {
        let seed = encode(&Value::Map(vec![
            (text("t"), text("x")),
            (
                text("list"),
                Value::Array(vec![
                    Value::from(1),
                    Value::from(300),
                    Value::Bytes(vec![9; 5]),
                ]),
            ),
            (
                text("inner"),
                Value::Map(vec![(text("a"), Value::from(-7))]),
            ),
        ]))
        .unwrap();
        let mut s: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        for _ in 0..20_000 {
            let mut b = seed.clone();
            for _ in 0..=(next() % 3) {
                let at = (next() as usize) % b.len();
                if let Some(x) = b.get_mut(at) {
                    *x = next() as u8;
                }
            }
            if next() % 4 == 0 {
                b.truncate((next() as usize) % b.len());
            }
            if let Ok(v) = decode(&b) {
                assert_eq!(encode(&v).unwrap(), b);
            }
        }
    }

    #[test]
    fn encode_sorts_keys_by_encoded_bytes() {
        let m = Value::Map(vec![
            (text("bb"), Value::from(1)),
            (text("a"), Value::from(2)),
        ]);
        assert_eq!(encode(&m).unwrap(), h("a261610262626201"));
    }

    #[test]
    fn encode_allocates_once_and_wipe_clears_every_string() {
        let mut v = Value::Map(vec![
            (text("password"), text("hunter2 hunter2")),
            (
                text("more"),
                Value::Array(vec![Value::Bytes(vec![7; 300]), text("seed")]),
            ),
        ]);
        let out = encode(&v).unwrap();
        assert_eq!(out.capacity(), out.len());
        wipe(&mut v);
        let Value::Map(pairs) = &v else { panic!() };
        for (k, val) in pairs {
            assert_eq!(k.as_text(), Some(""));
            match val {
                Value::Text(s) => assert!(s.is_empty()),
                Value::Array(a) => assert!(a.iter().all(|x| match x {
                    Value::Bytes(b) => b.is_empty(),
                    Value::Text(s) => s.is_empty(),
                    _ => false,
                })),
                _ => panic!(),
            }
        }
    }

    #[test]
    fn encode_refuses_what_decode_would() {
        let dup = Value::Map(vec![
            (text("a"), Value::from(1)),
            (text("a"), Value::from(2)),
        ]);
        assert!(encode(&dup).is_err());
        assert!(encode(&Value::Float(1.5)).is_err());
        assert!(encode(&Value::Tag(0, Box::new(text("")))).is_err());
        assert!(encode(&Value::Map(vec![(Value::from(1), Value::from(1))])).is_err());
    }
}
