// CTAP2 requests in and answers out (tacitd.md, The virtual key). integer keys and CTAP's canonical order, so not the vault's cbor.rs
use ciborium::value::{Integer, Value};

pub const OK: u8 = 0x00;
pub const INVALID_COMMAND: u8 = 0x01;
pub const INVALID_CBOR: u8 = 0x12;
pub const MISSING_PARAMETER: u8 = 0x14;
pub const CREDENTIAL_EXCLUDED: u8 = 0x19;
pub const UNSUPPORTED_ALGORITHM: u8 = 0x26;
pub const OPERATION_DENIED: u8 = 0x27;
pub const KEEPALIVE_CANCEL: u8 = 0x2d;
pub const NO_CREDENTIALS: u8 = 0x2e;
pub const NOT_ALLOWED: u8 = 0x30;
pub const PIN_NOT_SET: u8 = 0x35;

const ES256: i64 = -7;

#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    GetInfo,
    MakeCredential(MakeCredential),
    GetAssertion(GetAssertion),
    GetNextAssertion,
    Reset,
    Other,
}

#[derive(Debug, PartialEq, Eq)]
pub struct MakeCredential {
    pub cdh: [u8; 32],
    pub rp: String,
    pub user: Vec<u8>,
    pub username: String,
    pub display: String,
    pub es256: bool,
    pub exclude: Vec<Vec<u8>>,
    // a pinUvAuthParam of zero length
    pub pin_probe: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct GetAssertion {
    pub rp: String,
    pub cdh: [u8; 32],
    pub allow: Vec<Vec<u8>>,
    pub up: bool,
    pub uv: bool,
    pub pin_probe: bool,
}

fn int(i: i64) -> Value {
    Value::Integer(Integer::from(i))
}

fn text(s: &str) -> Value {
    Value::Text(s.into())
}

fn get(map: &[(Value, Value)], key: i64) -> Option<&Value> {
    map.iter()
        .find(|(k, _)| matches!(k, Value::Integer(i) if i128::from(*i) == i128::from(key)))
        .map(|(_, v)| v)
}

fn field<'a>(map: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    map.iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, v)| v)
}

fn cdh(v: Option<&Value>) -> Result<[u8; 32], u8> {
    let b = v.ok_or(MISSING_PARAMETER)?.as_bytes().ok_or(INVALID_CBOR)?;
    b.as_slice().try_into().map_err(|_| INVALID_CBOR)
}

fn ids(v: Option<&Value>) -> Result<Vec<Vec<u8>>, u8> {
    let Some(v) = v else {
        return Ok(vec![]);
    };
    v.as_array()
        .ok_or(INVALID_CBOR)?
        .iter()
        .map(|d| {
            d.as_map()
                .and_then(|m| field(m, "id"))
                .and_then(Value::as_bytes)
                .cloned()
                .ok_or(INVALID_CBOR)
        })
        .collect()
}

fn option(map: &[(Value, Value)], key: i64, name: &str) -> Result<Option<bool>, u8> {
    match get(map, key) {
        None => Ok(None),
        Some(o) => {
            let o = o.as_map().ok_or(INVALID_CBOR)?;
            match field(o, name) {
                None => Ok(None),
                Some(b) => b.as_bool().map(Some).ok_or(INVALID_CBOR),
            }
        }
    }
}

fn probe(v: Option<&Value>) -> bool {
    v.and_then(Value::as_bytes).is_some_and(|b| b.is_empty())
}

pub fn parse(msg: &[u8]) -> Result<Request, u8> {
    let (&cmd, body) = msg.split_first().ok_or(INVALID_COMMAND)?;
    let map = || -> Result<Vec<(Value, Value)>, u8> {
        let v: Value = ciborium::de::from_reader(body).map_err(|_| INVALID_CBOR)?;
        v.into_map().map_err(|_| INVALID_CBOR)
    };
    match cmd {
        0x04 => Ok(Request::GetInfo),
        0x07 => Ok(Request::Reset),
        0x08 => Ok(Request::GetNextAssertion),
        0x01 => {
            let m = map()?;
            let rp = get(&m, 2)
                .and_then(Value::as_map)
                .ok_or(MISSING_PARAMETER)?;
            let user = get(&m, 3)
                .and_then(Value::as_map)
                .ok_or(MISSING_PARAMETER)?;
            // name and display name cut to 64 bytes like CTAP allows, so a site can't store pages of text
            let s = |v: Option<&Value>| {
                let t = v.and_then(Value::as_text).unwrap_or_default();
                let mut end = t.len().min(64);
                while !t.is_char_boundary(end) {
                    end -= 1;
                }
                t.get(..end).unwrap_or_default().to_string()
            };
            let params = get(&m, 4)
                .and_then(Value::as_array)
                .ok_or(MISSING_PARAMETER)?;
            Ok(Request::MakeCredential(MakeCredential {
                cdh: cdh(get(&m, 1))?,
                rp: field(rp, "id")
                    .and_then(Value::as_text)
                    .ok_or(MISSING_PARAMETER)?
                    .into(),
                user: field(user, "id")
                    .and_then(Value::as_bytes)
                    .ok_or(MISSING_PARAMETER)?
                    .clone(),
                username: s(field(user, "name")),
                display: s(field(user, "displayName")),
                es256: params.iter().any(|p| {
                    p.as_map()
                        .and_then(|p| field(p, "alg"))
                        .and_then(Value::as_integer)
                        .is_some_and(|a| i128::from(a) == i128::from(ES256))
                }),
                exclude: ids(get(&m, 5))?,
                pin_probe: probe(get(&m, 8)),
            }))
        }
        0x02 => {
            let m = map()?;
            Ok(Request::GetAssertion(GetAssertion {
                rp: get(&m, 1)
                    .and_then(Value::as_text)
                    .ok_or(MISSING_PARAMETER)?
                    .into(),
                cdh: cdh(get(&m, 2))?,
                allow: ids(get(&m, 3))?,
                up: option(&m, 5, "up")?.unwrap_or(true),
                uv: option(&m, 5, "uv")?.unwrap_or(false),
                pin_probe: probe(get(&m, 6)),
            }))
        }
        _ => Ok(Request::Other),
    }
}

fn answer(pairs: Vec<(Value, Value)>) -> Vec<u8> {
    let mut out = vec![OK];
    // ciborium only fails on a writer that fails, and a Vec doesn't
    let _ = ciborium::ser::into_writer(&Value::Map(pairs), &mut out);
    out
}

pub fn info(aaguid: &[u8; 16]) -> Vec<u8> {
    answer(vec![
        (int(1), Value::Array(vec![text("FIDO_2_0")])),
        (int(3), Value::Bytes(aaguid.to_vec())),
        (
            int(4),
            Value::Map(vec![
                (text("rk"), Value::Bool(true)),
                (text("up"), Value::Bool(true)),
                (text("uv"), Value::Bool(true)),
                (text("plat"), Value::Bool(false)),
            ]),
        ),
        (int(5), int(1200)),
        (int(9), Value::Array(vec![text("usb")])),
        (
            int(10),
            Value::Array(vec![Value::Map(vec![
                (text("alg"), int(ES256)),
                (text("type"), text("public-key")),
            ])]),
        ),
    ])
}

pub fn made(auth_data: Vec<u8>) -> Vec<u8> {
    answer(vec![
        (int(1), text("none")),
        (int(2), Value::Bytes(auth_data)),
        (int(3), Value::Map(vec![])),
    ])
}

pub struct UserOut<'a> {
    pub id: &'a [u8],
    // only after UV (CTAP 2.1, 6.2.2)
    pub name: Option<&'a str>,
    pub display: Option<&'a str>,
}

pub fn assertion(
    cred: &[u8],
    auth_data: Vec<u8>,
    sig: Vec<u8>,
    user: Option<UserOut>,
    count: Option<usize>,
) -> Vec<u8> {
    let mut out = vec![
        (
            int(1),
            Value::Map(vec![
                (text("id"), Value::Bytes(cred.to_vec())),
                (text("type"), text("public-key")),
            ]),
        ),
        (int(2), Value::Bytes(auth_data)),
        (int(3), Value::Bytes(sig)),
    ];
    if let Some(u) = user {
        let mut m = vec![(text("id"), Value::Bytes(u.id.to_vec()))];
        if let Some(n) = u.name.filter(|n| !n.is_empty()) {
            m.push((text("name"), text(n)));
        }
        if let Some(d) = u.display.filter(|d| !d.is_empty()) {
            m.push((text("displayName"), text(d)));
        }
        out.push((int(4), Value::Map(m)));
    }
    if let Some(n) = count {
        out.push((int(5), int(i64::try_from(n).unwrap_or(i64::MAX))));
    }
    answer(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cbor(v: Value) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::ser::into_writer(&v, &mut out).unwrap();
        out
    }

    #[test]
    fn get_info_is_canonical_and_says_what_the_spec_says() {
        let got = info(&[0; 16]);
        assert_eq!(got[0], OK);
        let v: Value = ciborium::de::from_reader(&got[1..]).unwrap();
        let m = v.as_map().unwrap();
        let keys: Vec<i128> = m
            .iter()
            .map(|(k, _)| i128::from(k.as_integer().unwrap()))
            .collect();
        assert_eq!(keys, [1, 3, 4, 5, 9, 10]);
        let opts = get(m, 4).unwrap().as_map().unwrap();
        // canonical: shorter keys first, then bytewise
        let names: Vec<&str> = opts.iter().map(|(k, _)| k.as_text().unwrap()).collect();
        assert_eq!(names, ["rk", "up", "uv", "plat"]);
        assert_eq!(field(opts, "uv"), Some(&Value::Bool(true)));
    }

    #[test]
    fn a_get_assertion_reads_its_options_and_defaults() {
        let body = cbor(Value::Map(vec![
            (int(1), text("example.com")),
            (int(2), Value::Bytes(vec![3; 32])),
            (
                int(3),
                Value::Array(vec![Value::Map(vec![
                    (text("id"), Value::Bytes(vec![1; 16])),
                    (text("type"), text("public-key")),
                ])]),
            ),
            (int(5), Value::Map(vec![(text("up"), Value::Bool(false))])),
        ]));
        let got = parse(&[&[0x02][..], &body].concat()).unwrap();
        assert_eq!(
            got,
            Request::GetAssertion(GetAssertion {
                rp: "example.com".into(),
                cdh: [3; 32],
                allow: vec![vec![1; 16]],
                up: false,
                uv: false,
                pin_probe: false,
            })
        );
    }

    #[test]
    fn a_make_credential_finds_es256_among_the_algorithms() {
        let params = |algs: &[i64]| {
            Value::Array(
                algs.iter()
                    .map(|a| {
                        Value::Map(vec![
                            (text("alg"), int(*a)),
                            (text("type"), text("public-key")),
                        ])
                    })
                    .collect(),
            )
        };
        let req = |algs: &[i64], name: &str| {
            let body = cbor(Value::Map(vec![
                (int(1), Value::Bytes(vec![3; 32])),
                (int(2), Value::Map(vec![(text("id"), text("example.com"))])),
                (
                    int(3),
                    Value::Map(vec![
                        (text("id"), Value::Bytes(b"u1".to_vec())),
                        (text("name"), text(name)),
                    ]),
                ),
                (int(4), params(algs)),
                (int(8), Value::Bytes(vec![])),
            ]));
            parse(&[&[0x01][..], &body].concat()).unwrap()
        };
        let Request::MakeCredential(m) = req(&[-8, -7, -257], "alice") else {
            panic!()
        };
        assert!(m.es256 && m.pin_probe);
        assert_eq!((m.username.as_str(), m.display.as_str()), ("alice", ""));
        let Request::MakeCredential(m) = req(&[-8], "alice") else {
            panic!()
        };
        assert!(!m.es256);
        // 81 bytes, the 64-byte cut lands inside a 2-byte char and backs up to before it
        let Request::MakeCredential(m) = req(&[-7], &format!("a{}", "é".repeat(40))) else {
            panic!()
        };
        assert_eq!(m.username, format!("a{}", "é".repeat(31)));
    }

    #[test]
    fn junk_and_missing_parts_get_their_codes() {
        assert_eq!(parse(&[0x02, 0xff]), Err(INVALID_CBOR));
        assert_eq!(parse(&[0x02, 0xa0]), Err(MISSING_PARAMETER));
        assert_eq!(parse(&[]), Err(INVALID_COMMAND));
        assert_eq!(parse(&[0x06]), Ok(Request::Other));
    }

    // what any program running as you can send the virtual key: real requests with bytes changed, cut short or
    // claiming huge lengths. a parse error is fine, a panic or a giant alocation isn't
    #[test]
    fn mutated_requests_never_panic() {
        let mut next = crate::tests::xorshift(0x9e37_79b9_7f4a_7c15);
        let make = cbor(Value::Map(vec![
            (int(1), Value::Bytes(vec![3; 32])),
            (int(2), Value::Map(vec![(text("id"), text("example.com"))])),
            (
                int(3),
                Value::Map(vec![
                    (text("id"), Value::Bytes(b"u1".to_vec())),
                    (text("name"), text("alice")),
                ]),
            ),
            (
                int(4),
                Value::Array(vec![Value::Map(vec![(text("alg"), int(-7))])]),
            ),
            (
                int(5),
                Value::Array(vec![Value::Map(vec![(
                    text("id"),
                    Value::Bytes(vec![1; 16]),
                )])]),
            ),
        ]));
        let get = cbor(Value::Map(vec![
            (int(1), text("example.com")),
            (int(2), Value::Bytes(vec![3; 32])),
            (int(5), Value::Map(vec![(text("up"), Value::Bool(false))])),
        ]));
        let seeds = [[&[0x01][..], &make].concat(), [&[0x02][..], &get].concat()];
        for huge in [
            &b"\x02\x5b\xff\xff\xff\xff\xff\xff\xff\xff"[..],
            b"\x02\x9b\xff\xff\xff\xff\xff\xff\xff\xff",
            b"\x02\xbb\xff\xff\xff\xff\xff\xff\xff\xff",
            b"\x01\x7b\x00\x00\x00\x01\x00\x00\x00\x00",
        ] {
            assert!(parse(huge).is_err());
        }
        // nested past ciborium's limit
        let mut deep = vec![0x02];
        deep.extend(std::iter::repeat_n(0x81, 5000));
        assert!(parse(&deep).is_err());
        for _ in 0..30_000 {
            let mut b = seeds[(next() % 2) as usize].clone();
            for _ in 0..=(next() % 4) {
                let at = (next() as usize) % b.len();
                b[at] = next() as u8;
            }
            if next() % 4 == 0 {
                b.truncate((next() as usize) % b.len());
            }
            let _ = parse(&b);
        }
    }

    #[test]
    fn a_user_without_uv_carries_only_its_id() {
        let got = assertion(
            &[1; 16],
            vec![0; 37],
            vec![0x30],
            Some(UserOut {
                id: b"u1",
                name: None,
                display: None,
            }),
            Some(2),
        );
        let v: Value = ciborium::de::from_reader(&got[1..]).unwrap();
        let m = v.as_map().unwrap();
        let user = get(m, 4).unwrap().as_map().unwrap();
        assert_eq!(user.len(), 1);
        assert_eq!(get(m, 5), Some(&int(2)));
    }
}
