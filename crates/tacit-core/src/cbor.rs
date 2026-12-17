// deterministic CBOR (RFC 8949 4.2.1), the only place bytes get read or made
use ciborium::value::Value;

use crate::error::{Error, Result};

pub const MAX_OBJECT: usize = 1 << 20;
const MAX_DEPTH: usize = 16;

pub fn decode(bytes: &[u8]) -> Result<Value> {
    if bytes.len() > MAX_OBJECT {
        return Err(Error::Limit("object over 1 MiB"));
    }
    let mut rest = bytes;
    let v: Value = ciborium::de::from_reader_with_recursion_limit(&mut rest, MAX_DEPTH)
        .map_err(|_| Error::Malformed("cbor"))?;
    if !rest.is_empty() {
        return Err(Error::Malformed("trailing bytes"));
    }
    // ciborium takes long ints, indefinite lengths, unsorted maps and undefined
    if encode(&v)? != bytes {
        return Err(Error::Malformed("not the canonical encoding"));
    }
    Ok(v)
}

// map keys come out sorted, so callers build maps in any order
pub fn encode(v: &Value) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(&canon(v, 0)?, &mut out)
        .map_err(|_| Error::Malformed("cbor encode"))?;
    if out.len() > MAX_OBJECT {
        return Err(Error::Limit("object over 1 MiB"));
    }
    Ok(out)
}

fn canon(v: &Value, depth: usize) -> Result<Value> {
    match v {
        Value::Float(_) => Err(Error::Malformed("float")),
        Value::Tag(..) => Err(Error::Malformed("tag")),
        Value::Array(items) => {
            if depth >= MAX_DEPTH {
                return Err(Error::Limit("nesting over 16"));
            }
            let items = items
                .iter()
                .map(|i| canon(i, depth + 1))
                .collect::<Result<Vec<_>>>()?;
            Ok(Value::Array(items))
        }
        Value::Map(pairs) => {
            if depth >= MAX_DEPTH {
                return Err(Error::Limit("nesting over 16"));
            }
            let mut keyed = Vec::with_capacity(pairs.len());
            for (k, val) in pairs {
                if !matches!(k, Value::Text(_)) {
                    return Err(Error::Malformed("map key isn't text"));
                }
                let mut kb = Vec::new();
                ciborium::ser::into_writer(k, &mut kb)
                    .map_err(|_| Error::Malformed("cbor encode"))?;
                keyed.push((kb, k.clone(), canon(val, depth + 1)?));
            }
            keyed.sort_by(|a, b| a.0.cmp(&b.0));
            if keyed.windows(2).any(|w| matches!(w, [a, b] if a.0 == b.0)) {
                return Err(Error::Malformed("duplicate map key"));
            }
            Ok(Value::Map(
                keyed.into_iter().map(|(_, k, v)| (k, v)).collect(),
            ))
        }
        other => Ok(other.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        s.as_bytes()
            .chunks(2)
            .map(|c| u8::from_str_radix(core::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect()
    }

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
