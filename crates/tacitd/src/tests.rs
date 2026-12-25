// the daemon end to end on a vault folder in a temp dir, CTAP and socket requests in, a script answering the prompts
use std::collections::VecDeque;
use std::path::PathBuf;
use std::time::Duration;

use ciborium::value::{Integer, Value};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use zeroize::Zeroizing;

use crate::ctap;
use crate::ops;
use crate::prompt::{Prompter, Said};
use crate::session::Daemon;

const PIN: &str = "1234";

#[derive(Default)]
struct Script {
    pins: VecDeque<&'static str>,
    confirms: VecDeque<bool>,
    asked: Vec<String>,
    // no to whatever comes once the script runs out
    refuse: bool,
}

impl Prompter for Script {
    fn pin(&mut self, desc: &str, _: Option<&str>) -> Said<Zeroizing<String>> {
        self.asked.push(format!("pin: {desc}"));
        match self.pins.pop_front() {
            Some("") => Said::No,
            Some(p) => Said::Yes(Zeroizing::new(p.into())),
            None if self.refuse => Said::No,
            None => panic!("a PIN nobody expected: {desc}"),
        }
    }

    fn confirm(&mut self, desc: &str) -> Said<()> {
        self.asked.push(format!("click: {desc}"));
        match self.confirms.pop_front() {
            Some(true) => Said::Yes(()),
            Some(false) => Said::No,
            None if self.refuse => Said::No,
            None => panic!("a click nobody expected: {desc}"),
        }
    }
}

// the same noise every run, the ctap.rs and hid.rs tests use it too
pub fn xorshift(mut s: u64) -> impl FnMut() -> u64 {
    move || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    }
}

fn folder(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("tacitd-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (vault, made) = tacitd::make_vault(&root, PIN.as_bytes(), b"password", None).unwrap();
    tacitd::write_vault(&root, &vault, &made).unwrap();
    root
}

fn daemon(name: &str) -> Daemon<Script> {
    Daemon::new(folder(name), Script::default())
}

fn int(i: i64) -> Value {
    Value::Integer(Integer::from(i))
}

fn text(s: &str) -> Value {
    Value::Text(s.into())
}

fn cbor(cmd: u8, v: Value) -> Vec<u8> {
    let mut out = vec![cmd];
    ciborium::ser::into_writer(&v, &mut out).unwrap();
    out
}

fn descriptors(ids: &[Vec<u8>]) -> Value {
    Value::Array(
        ids.iter()
            .map(|i| {
                Value::Map(vec![
                    (text("id"), Value::Bytes(i.clone())),
                    (text("type"), text("public-key")),
                ])
            })
            .collect(),
    )
}

fn make(rp: &str, user: &[u8], name: &str, exclude: &[Vec<u8>]) -> Vec<u8> {
    let mut m = vec![
        (int(1), Value::Bytes(vec![1; 32])),
        (int(2), Value::Map(vec![(text("id"), text(rp))])),
        (
            int(3),
            Value::Map(vec![
                (text("id"), Value::Bytes(user.to_vec())),
                (text("name"), text(name)),
            ]),
        ),
        (
            int(4),
            Value::Array(vec![Value::Map(vec![
                (text("alg"), int(-7)),
                (text("type"), text("public-key")),
            ])]),
        ),
    ];
    if !exclude.is_empty() {
        m.push((int(5), descriptors(exclude)));
    }
    cbor(0x01, Value::Map(m))
}

fn get(rp: &str, allow: &[Vec<u8>], up: bool, uv: bool) -> Vec<u8> {
    let mut m = vec![(int(1), text(rp)), (int(2), Value::Bytes(vec![2; 32]))];
    if !allow.is_empty() {
        m.push((int(3), descriptors(allow)));
    }
    m.push((
        int(5),
        Value::Map(vec![
            (text("up"), Value::Bool(up)),
            (text("uv"), Value::Bool(uv)),
        ]),
    ));
    cbor(0x02, Value::Map(m))
}

fn answer(reply: &[u8]) -> Vec<(Value, Value)> {
    assert_eq!(reply[0], ctap::OK, "status {:#04x}", reply[0]);
    let v: Value = ciborium::de::from_reader(&reply[1..]).unwrap();
    v.into_map().unwrap()
}

fn at(m: &[(Value, Value)], key: i64) -> &Value {
    &m.iter()
        .find(|(k, _)| k.as_integer() == Some(Integer::from(key)))
        .unwrap()
        .1
}

// the credential ID and public key from a MakeCredential answer
fn made(reply: &[u8]) -> (Vec<u8>, VerifyingKey) {
    let m = answer(reply);
    assert_eq!(at(&m, 1), &text("none"));
    let ad = at(&m, 2).as_bytes().unwrap();
    assert_eq!(ad[32], 0x5d);
    assert_eq!(&ad[53..55], &[0, 16]);
    let cred = ad[55..71].to_vec();
    let cose: Value = ciborium::de::from_reader(&ad[71..]).unwrap();
    let cose = cose.into_map().unwrap();
    let x = at(&cose, -2).as_bytes().unwrap();
    let y = at(&cose, -3).as_bytes().unwrap();
    let point = [&[4][..], x, y].concat();
    (cred, VerifyingKey::from_sec1_bytes(&point).unwrap())
}

// the flags of a GetAssertion answer, after its signature checks against the key
fn signed(reply: &[u8], key: &VerifyingKey) -> (u8, Vec<(Value, Value)>) {
    let m = answer(reply);
    let ad = at(&m, 2).as_bytes().unwrap().clone();
    let sig = Signature::from_der(at(&m, 3).as_bytes().unwrap()).unwrap();
    key.verify(&[&ad[..], &[2; 32]].concat(), &sig).unwrap();
    (ad[32], m)
}

#[test]
fn a_passkey_is_made_with_the_pin_and_signs_in_with_it_again() {
    let mut d = daemon("make");
    d.prompt.pins.push_back(PIN);
    let (cred, key) = made(&d.ctap(&make("example.com", b"u1", "alice", &[])));
    assert!(d.prompt.asked[0].contains("example.com as alice"));
    // marked UV: a PIN every time, even with the session open and the browser not asking
    d.prompt.pins.push_back(PIN);
    let (flags, m) = signed(
        &d.ctap(&get(
            "example.com",
            std::slice::from_ref(&cred),
            true,
            false,
        )),
        &key,
    );
    assert_eq!(flags, 0x1d);
    // an allow list: no user in the answer
    assert!(
        m.iter()
            .all(|(k, _)| k.as_integer() != Some(Integer::from(4)))
    );
    assert_eq!(d.prompt.asked.len(), 2);
    // a site this vault has nothing for
    assert_eq!(
        d.ctap(&get("other.example", &[], true, false)),
        [ctap::NO_CREDENTIALS]
    );
    let _ = std::fs::remove_dir_all(&d.root);
}

#[test]
fn the_silent_check_answers_from_the_index_without_asking() {
    let mut d = daemon("silent");
    d.prompt.pins.push_back(PIN);
    let (cred, _) = made(&d.ctap(&make("example.com", b"u1", "alice", &[])));
    let asked = d.prompt.asked.len();
    let reply = d.ctap(&get(
        "example.com",
        &[vec![9; 16], cred.clone()],
        false,
        false,
    ));
    let m = answer(&reply);
    assert_eq!(at(&m, 1).as_map().unwrap()[0].1, Value::Bytes(cred));
    // presence off, and the UV key isn't open so the signature is random bytes
    assert_eq!(at(&m, 2).as_bytes().unwrap()[32], 0x18);
    assert_eq!(d.prompt.asked.len(), asked);
    assert_eq!(
        d.ctap(&get("example.com", &[vec![9; 16]], false, false)),
        [ctap::NO_CREDENTIALS]
    );
    // nothing open: the index slot opens with no PIN, so still no prompt
    d.lock();
    answer(&d.ctap(&get("example.com", &[], false, false)));
    assert_eq!(d.prompt.asked.len(), asked);
    // a device from before index slots: the PIN first, then the same answer
    std::fs::remove_file(d.root.join("local/index.key")).unwrap();
    d.lock();
    d.prompt.pins.push_back(PIN);
    answer(&d.ctap(&get("example.com", &[], false, false)));
    assert!(
        d.prompt
            .asked
            .last()
            .unwrap()
            .contains("Unlock Tacit to sign in to example.com")
    );
    let _ = std::fs::remove_dir_all(&d.root);
}

#[test]
fn an_index_an_epoch_behind_reloads_from_the_index_slot_and_a_broken_one_is_tried_once() {
    let mut d = daemon("behind");
    d.prompt.pins.push_back(PIN);
    let (cred, _) = made(&d.ctap(&make("example.com", b"u1", "alice", &[])));
    let silent = get("example.com", std::slice::from_ref(&cred), false, false);
    d.index_behind();
    answer(&d.ctap(&silent));
    let file = d.root.join("local/index.key");
    let key = std::fs::read(&file).unwrap();
    std::fs::write(&file, b"junk").unwrap();
    d.index_behind();
    assert_eq!(d.ctap(&silent), [ctap::NO_CREDENTIALS]);
    // fixed on disk, still not asked again till a restart
    std::fs::write(&file, &key).unwrap();
    assert_eq!(d.ctap(&silent), [ctap::NO_CREDENTIALS]);
    let mut d = Daemon::new(d.root.clone(), Script::default());
    answer(&d.ctap(&silent));
    let _ = std::fs::remove_dir_all(&d.root);
}

#[test]
fn two_passkeys_come_one_after_the_other_and_only_straight_after() {
    let mut d = daemon("next");
    d.prompt.pins.extend([PIN, PIN]);
    let (a, ka) = made(&d.ctap(&make("example.com", b"u1", "alice", &[])));
    let (b, kb) = made(&d.ctap(&make("example.com", b"u2", "bob", &[])));
    d.prompt.pins.push_back(PIN);
    let reply = d.ctap(&get("example.com", &[], true, true));
    let first = answer(&reply);
    assert_eq!(at(&first, 5), &int(2));
    let ids = [at(&first, 1).as_map().unwrap()[0]
        .1
        .as_bytes()
        .unwrap()
        .clone()];
    let (k1, k2) = if ids[0] == a { (&ka, &kb) } else { (&kb, &ka) };
    let (_, m) = signed(&reply, k1);
    // verified, so the user's name comes too
    assert_eq!(at(&m, 4).as_map().unwrap().len(), 2);
    let (flags, second) = signed(&d.ctap(&[0x08]), k2);
    assert_eq!(flags, 0x1d);
    let other = at(&second, 1).as_map().unwrap()[0]
        .1
        .as_bytes()
        .unwrap()
        .clone();
    assert!(other == a || other == b);
    assert_ne!(other, ids[0]);
    assert_eq!(d.ctap(&[0x08]), [ctap::NOT_ALLOWED]);
    // anything in between throws the rest away
    d.prompt.pins.push_back(PIN);
    answer(&d.ctap(&get("example.com", &[], true, true)));
    answer(&d.ctap(&[0x04]));
    assert_eq!(d.ctap(&[0x08]), [ctap::NOT_ALLOWED]);
    // a command that doesn't parse too
    d.prompt.pins.push_back(PIN);
    answer(&d.ctap(&get("example.com", &[], true, true)));
    assert_eq!(d.ctap(&[0x02, 0xff]), [ctap::INVALID_CBOR]);
    assert_eq!(d.ctap(&[0x08]), [ctap::NOT_ALLOWED]);
    // and so does the time running out
    d.prompt.pins.push_back(PIN);
    answer(&d.ctap(&get("example.com", &[], true, true)));
    d.age(Duration::from_secs(31));
    assert_eq!(d.ctap(&[0x08]), [ctap::NOT_ALLOWED]);
    let _ = std::fs::remove_dir_all(&d.root);
}

#[test]
fn an_excluded_credential_asks_for_a_click_and_says_so() {
    let mut d = daemon("exclude");
    d.prompt.pins.push_back(PIN);
    let (cred, _) = made(&d.ctap(&make("example.com", b"u1", "alice", &[])));
    d.prompt.confirms.push_back(true);
    assert_eq!(
        d.ctap(&make("example.com", b"u1", "alice", &[cred])),
        [ctap::CREDENTIAL_EXCLUDED]
    );
    // one from a hardware key isn't ours, so a new passkey is made
    d.prompt.pins.push_back(PIN);
    made(&d.ctap(&make("example.com", b"u1", "alice", &[vec![3; 32]])));
    let _ = std::fs::remove_dir_all(&d.root);
}

#[test]
fn no_and_cancel_and_wrong_pins_stop_the_request_and_reset_is_refused() {
    let mut d = daemon("no");
    d.prompt.pins.push_back("");
    assert_eq!(
        d.ctap(&make("example.com", b"u1", "alice", &[])),
        [ctap::OPERATION_DENIED]
    );
    d.prompt.pins.extend(["0000", "0000", "0000"]);
    assert_eq!(d.ctap(&make("example.com", b"u1", "alice", &[])), [0x7f]);
    // wrong PINs open nothing past the index, which the device's own slot gave
    assert!(d.session_left().is_none());
    assert_eq!(d.ctap(&[0x07]), [ctap::OPERATION_DENIED]);
    assert_eq!(d.ctap(&[0x06]), [ctap::INVALID_COMMAND]);
    // the .dummy touch Chromium asks for keeps nothing
    d.prompt.confirms.push_back(true);
    answer(&d.ctap(&make(".dummy", b"x", "", &[])));
    assert!(d.session_left().is_none());
    let said: Vec<_> = d
        .log_lines(10)
        .into_iter()
        .map(|l| (l.request, l.client, l.outcome))
        .collect();
    let key = |r: &str, o: &str| (r.to_string(), "virtual-key".to_string(), o.to_string());
    assert_eq!(
        said,
        [
            key("make", "no"),
            key("make", "error"),
            key("reset", "no"),
            key("make", "ok")
        ]
    );
    let _ = std::fs::remove_dir_all(&d.root);
}

fn handle(d: &mut Daemon<Script>, r: &Value) -> Value {
    ops::handle(d, r, "test")
}

fn req(op: &str, args: Vec<(Value, Value)>) -> Value {
    let mut m = vec![(text("op"), text(op))];
    m.extend(args);
    Value::Map(m)
}

fn ok(v: &Value) -> &[(Value, Value)] {
    let m = v.as_map().unwrap();
    assert!(
        m.iter()
            .any(|(k, v)| k == &text("ok") && v == &Value::Bool(true)),
        "{v:?}"
    );
    m
}

fn field<'a>(m: &'a [(Value, Value)], name: &str) -> &'a Value {
    &m.iter().find(|(k, _)| k == &text(name)).unwrap().1
}

#[test]
fn the_socket_adds_lists_gets_and_removes_a_login_with_a_pin_then_clicks() {
    let mut d = daemon("api");
    let st = handle(&mut d, &req("status", vec![]));
    assert_eq!(field(ok(&st), "locked"), &Value::Bool(true));
    d.prompt.pins.push_back(PIN);
    let fields = Value::Map(vec![
        (text("title"), text("bank")),
        (text("password"), text("hunter2")),
        (text("totp"), text("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")),
    ]);
    ok(&handle(&mut d, &req("add", vec![(text("fields"), fields)])));
    let list = handle(&mut d, &req("list", vec![]));
    let items = field(ok(&list), "items").as_array().unwrap();
    assert_eq!(items.len(), 1);
    // the session is open now: a click each
    d.prompt.confirms.extend([true, true, false]);
    let got = handle(&mut d, &req("get", vec![(text("name"), text("bank"))]));
    let f = field(ok(&got), "fields").as_map().unwrap();
    assert_eq!(field(f, "password"), &text("hunter2"));
    let code = handle(&mut d, &req("totp", vec![(text("name"), text("BANK"))]));
    assert_eq!(field(ok(&code), "code").as_text().unwrap().len(), 6);
    let refused = handle(&mut d, &req("rm", vec![(text("name"), text("bank"))]));
    assert_eq!(field(refused.as_map().unwrap(), "ok"), &Value::Bool(false));
    // a passkey field isn't something the socket writes
    let bad = Value::Map(vec![(text("key"), text("x"))]);
    let refused = handle(&mut d, &req("add", vec![(text("fields"), bad)]));
    assert_eq!(field(refused.as_map().unwrap(), "ok"), &Value::Bool(false));
    // no click for an empty edit
    let empty = vec![
        (text("name"), text("bank")),
        (text("fields"), Value::Map(vec![])),
    ];
    let refused = handle(&mut d, &req("edit", empty));
    assert_eq!(field(refused.as_map().unwrap(), "ok"), &Value::Bool(false));
    // after 5 idle minutes the session goes and the PIN is back
    d.age(Duration::from_secs(5 * 60 + 1));
    d.prompt.pins.push_back(PIN);
    ok(&handle(
        &mut d,
        &req("rm", vec![(text("name"), text("bank"))]),
    ));
    let list = handle(&mut d, &req("list", vec![]));
    assert!(field(ok(&list), "items").as_array().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&d.root);
}

#[test]
fn a_list_doesnt_keep_the_session_open() {
    let mut d = daemon("idle");
    d.prompt.pins.push_back(PIN);
    let fields = Value::Map(vec![(text("title"), text("bank"))]);
    ok(&handle(&mut d, &req("add", vec![(text("fields"), fields)])));
    d.age(Duration::from_secs(4 * 60));
    ok(&handle(&mut d, &req("list", vec![])));
    d.age(Duration::from_secs(2 * 60));
    d.prompt.pins.push_back(PIN);
    ok(&handle(
        &mut d,
        &req("get", vec![(text("name"), text("bank"))]),
    ));
    assert!(d.prompt.asked.last().unwrap().starts_with("pin: "));
    let _ = std::fs::remove_dir_all(&d.root);
}

#[test]
fn a_screen_lock_drops_the_session_and_keeps_the_index() {
    let mut d = daemon("locked");
    d.prompt.pins.push_back(PIN);
    let fields = Value::Map(vec![
        (text("title"), text("bank")),
        (text("password"), text("hunter2")),
    ]);
    ok(&handle(&mut d, &req("add", vec![(text("fields"), fields)])));
    d.drop_session();
    let st = handle(&mut d, &req("status", vec![]));
    assert_eq!(field(ok(&st), "locked"), &Value::Bool(false));
    assert_eq!(field(ok(&st), "session_left"), &Value::Null);
    // the list needs no PIN, the password does
    ok(&handle(&mut d, &req("list", vec![])));
    d.prompt.pins.push_back(PIN);
    ok(&handle(
        &mut d,
        &req("get", vec![(text("name"), text("bank"))]),
    ));
    assert_eq!(d.prompt.asked.len(), 2);
    let _ = std::fs::remove_dir_all(&d.root);
}

#[test]
fn requests_are_logged_with_the_item_sealed_and_secrets_are_rate_limited() {
    let mut d = daemon("limit");
    d.prompt.pins.push_back(PIN);
    let fields = Value::Map(vec![
        (text("title"), text("bank")),
        (text("totp"), text("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")),
    ]);
    ok(&handle(&mut d, &req("add", vec![(text("fields"), fields)])));
    d.prompt.confirms.extend([true; 19]);
    for _ in 0..19 {
        ok(&handle(
            &mut d,
            &req("totp", vec![(text("name"), text("bank"))]),
        ));
    }
    // the 21st in a minute is refused before anyone is asked
    let refused = handle(&mut d, &req("totp", vec![(text("name"), text("bank"))]));
    assert_eq!(field(refused.as_map().unwrap(), "ok"), &Value::Bool(false));
    let text_on_disk = std::fs::read_to_string(d.root.join("local/log")).unwrap();
    assert!(!text_on_disk.contains("bank"));
    let log = handle(&mut d, &req("log", vec![]));
    let lines = field(ok(&log), "lines").as_array().unwrap();
    assert_eq!(lines.len(), 21);
    let last = lines.last().unwrap().as_map().unwrap();
    assert_eq!(field(last, "client"), &text("test"));
    assert_eq!(field(last, "outcome"), &text("limited"));
    assert_eq!(field(last, "detail"), &text("bank"));
    let _ = std::fs::remove_dir_all(&d.root);
}

#[test]
fn a_browser_sign_in_over_the_limit_is_refused_before_any_prompt_and_logged() {
    let mut d = daemon("ctap-limit");
    d.prompt.pins.push_back(PIN);
    let (cred, _) = made(&d.ctap(&make("example.com", b"u1", "alice", &[])));
    while d.within_limit(crate::session::Origin::Browser) {}
    // the script panics on a prompt nobody expected, so none comes
    assert_eq!(
        d.ctap(&get(
            "example.com",
            std::slice::from_ref(&cred),
            true,
            false
        )),
        [0x7f]
    );
    // a silent check signs nothing and isn't limited
    answer(&d.ctap(&get("example.com", &[cred], false, false)));
    let log = handle(&mut d, &req("log", vec![]));
    let lines = field(ok(&log), "lines").as_array().unwrap();
    let outcomes: Vec<&str> = lines
        .iter()
        .map(|l| field(l.as_map().unwrap(), "outcome").as_text().unwrap())
        .collect();
    assert_eq!(outcomes, ["ok", "limited", "ok"]);
    let _ = std::fs::remove_dir_all(&d.root);
}

#[test]
fn the_prompt_names_the_item_found_and_a_full_browser_budget_leaves_the_socket_alone() {
    let mut d = daemon("named");
    d.prompt.pins.push_back(PIN);
    let fields = Value::Map(vec![
        (text("title"), text("bank")),
        (text("username"), text("me")),
        (text("password"), text("hunter2")),
    ]);
    let added = handle(&mut d, &req("add", vec![(text("fields"), fields)]));
    let id = field(ok(&added), "id").as_text().unwrap().to_string();
    // the browsers used up theirs
    while d.within_limit(crate::session::Origin::Browser) {}
    // asked for by an ID prefix, the click still says which login it is and who asked
    d.prompt.confirms.push_back(true);
    ok(&handle(
        &mut d,
        &req("get", vec![(text("name"), text(&id[..6]))]),
    ));
    let asked = d.prompt.asked.last().unwrap();
    assert!(
        asked.contains("bank (me)") && asked.contains("test asked"),
        "{asked}"
    );
    let _ = std::fs::remove_dir_all(&d.root);
}

#[test]
fn site_text_loses_its_control_characters_and_bidi_overrides_before_it_is_shown() {
    use crate::session::clean;
    assert_eq!(clean("a\u{1b}[2Jb\nc\u{202e}d", 64), "a[2Jbcd");
    assert_eq!(clean("abcdef", 3), "abc…");
}

fn items(d: &mut Daemon<Script>) -> usize {
    let Ok(o) = d.open_index(None) else {
        panic!("the vault didn't open")
    };
    o.vault.ids().len()
}

// what a hostile program can send through the virtual key or the socket, with every prompt refused: always a
// well-formed answer, nothing in the vault changes, and tacitd is still answering at the end
#[test]
fn mutated_requests_to_the_daemon_get_an_answer_and_change_nothing() {
    let mut d = daemon("fuzz");
    d.prompt.pins.push_back(PIN);
    let (cred, key) = made(&d.ctap(&make("example.com", b"u1", "alice", &[])));
    d.prompt.refuse = true;
    let mut next = xorshift(0x2545_f491_4f6c_dd1d);
    let ctap_seeds = [
        make("example.com", b"u2", "bob", std::slice::from_ref(&cred)),
        make(".dummy", b"u3", "x", &[]),
        get("example.com", std::slice::from_ref(&cred), true, false),
        get("example.com", &[], false, false),
        vec![0x04],
        vec![0x08],
    ];
    let mut answered = 0;
    for i in 0..1500 {
        // past the rate limit nothing gets as far as a prompt
        if i % 100 == 0 {
            d.forget_limits();
        }
        let mut b = ctap_seeds[(next() as usize) % ctap_seeds.len()].clone();
        for _ in 0..(next() % 4) {
            let at = (next() as usize) % b.len();
            b[at] = next() as u8;
        }
        if next() % 5 == 0 {
            b.truncate((next() as usize) % (b.len() + 1));
        }
        let reply = d.ctap(&b);
        assert!(!reply.is_empty());
        if reply[0] == ctap::OK && reply.len() > 1 {
            let v: Value = ciborium::de::from_reader(&reply[1..]).unwrap();
            assert!(v.is_map());
            answered += 1;
        }
    }
    let pool = [
        text("bank"),
        text(""),
        text("\u{1b}[2J\u{202e}"),
        text(&"x".repeat(5000)),
        int(-1),
        Value::Bytes(vec![0; 40]),
        Value::Null,
        Value::Bool(true),
        Value::Array(vec![text("a"), int(2)]),
        Value::Map(vec![(text("title"), text("t"))]),
        Value::Map(vec![(text("totp"), text("not base32 !"))]),
        Value::Map(vec![(text("password"), int(3))]),
        Value::Map(vec![(int(1), text("x"))]),
    ];
    let ops = [
        "status", "lock", "log", "list", "get", "totp", "add", "edit", "rm", "export", "nope",
    ];
    let names = ["op", "name", "fields", "password", "printed", "other"];
    let mut oks = 0;
    for i in 0..1500 {
        if i % 100 == 0 {
            d.forget_limits();
        }
        let mut m: Vec<(Value, Value)> = Vec::new();
        if next() % 8 != 0 {
            m.push((text("op"), text(ops[(next() as usize) % ops.len()])));
        }
        for _ in 0..(next() % 3) {
            let k = names[(next() as usize) % names.len()];
            m.push((text(k), pool[(next() as usize) % pool.len()].clone()));
        }
        let r = match next() % 4 {
            0 => pool[(next() as usize) % pool.len()].clone(),
            _ => Value::Map(m),
        };
        let reply = handle(&mut d, &r);
        let reply = reply.as_map().expect("every answer is a map");
        let said = field(reply, "ok").as_bool().expect("ok is a bool");
        oks += usize::from(said);
    }
    // some got all the way through, it isn't all refused at the door
    assert!(answered > 50 && oks > 50, "{answered} {oks}");
    assert!(d.prompt.asked.len() > 100);
    // the passkey is the only thing in it and still signs in
    d.prompt.refuse = false;
    d.forget_limits();
    d.prompt.pins.push_back(PIN);
    signed(
        &d.ctap(&get(
            "example.com",
            std::slice::from_ref(&cred),
            true,
            false,
        )),
        &key,
    );
    assert_eq!(items(&mut d), 1);
    let _ = std::fs::remove_dir_all(&d.root);
}

// export is an admin action: the password and both recovery keys checked before anything is asked, then a fresh
// PIN even with the session open, and every item comes back with its fields as bytes
#[test]
fn an_export_needs_the_password_and_both_keys_then_a_fresh_pin() {
    let root = std::env::temp_dir().join(format!("tacitd-export-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (vault, made) = tacitd::make_vault(&root, PIN.as_bytes(), b"password", None).unwrap();
    tacitd::write_vault(&root, &vault, &made).unwrap();
    let mut d = Daemon::new(root, Script::default());
    d.prompt.pins.push_back(PIN);
    let fields = Value::Map(vec![
        (text("title"), text("bank")),
        (text("password"), text("hunter2")),
    ]);
    ok(&handle(&mut d, &req("add", vec![(text("fields"), fields)])));
    let keys = |n: usize| {
        Value::Array(
            made.printed
                .iter()
                .cycle()
                .take(n)
                .map(|k| Value::Bytes(k.expose().to_vec()))
                .collect(),
        )
    };
    let export = |password: &str, n: usize| {
        req(
            "export",
            vec![
                (text("password"), text(password)),
                (text("printed"), keys(n)),
            ],
        )
    };
    let asked = d.prompt.asked.len();
    // 3 repeats the first key, the slot still opens with that
    for wrong in [
        export("wrong", 2),
        export("password", 1),
        export("password", 3),
    ] {
        let got = handle(&mut d, &wrong);
        assert_eq!(field(got.as_map().unwrap(), "ok"), &Value::Bool(false));
    }
    assert_eq!(d.prompt.asked.len(), asked);
    // the session is open, and still it's the PIN
    d.prompt.pins.push_back(PIN);
    let got = handle(&mut d, &export("password", 2));
    let m = ok(&got);
    assert!(
        d.prompt
            .asked
            .last()
            .unwrap()
            .starts_with("pin: Export everything")
    );
    assert_eq!(field(m, "vault"), &Value::Bytes(vault.to_vec()));
    let items = field(m, "items").as_array().unwrap();
    assert_eq!(items.len(), 1);
    let item = items[0].as_map().unwrap();
    let fields = field(item, "fields").as_array().unwrap();
    assert!(fields.contains(&Value::Array(vec![
        text("password"),
        Value::Bytes(b"hunter2".to_vec())
    ])));
    // with the socket's budget used up, refused before the password check
    while d.within_limit(crate::session::Origin::Socket) {}
    handle(&mut d, &export("wrong", 2));
    let log = handle(&mut d, &req("log", vec![]));
    let last = field(ok(&log), "lines").as_array().unwrap().last().unwrap();
    assert_eq!(field(last.as_map().unwrap(), "outcome"), &text("limited"));
    let _ = std::fs::remove_dir_all(&d.root);
}

// the relay between tacit-uhid and the core loop, fed what a program holding the hidraw node could send
#[test]
fn junk_on_the_virtual_key_never_stops_the_relay_and_it_still_answers_after() {
    use crate::hid::{self, frames};
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::sync::mpsc;

    let (mut ours, mut theirs) = UnixStream::pair().unwrap();
    let (jobs, rx) = mpsc::channel();
    let cancel = crate::prompt::Cancel::default();
    let relay = std::thread::spawn(move || crate::relay(&mut theirs, &jobs, &cancel).is_ok());
    // stand-in core loop, every CTAP request answered at once
    std::thread::spawn(move || {
        for job in rx {
            if let crate::Job::Ctap(_, _, reply) = job {
                let _ = reply.send(vec![ctap::NO_CREDENTIALS]);
            }
        }
    });
    let (got, out) = mpsc::channel();
    let mut reader = ours.try_clone().unwrap();
    std::thread::spawn(move || {
        let mut r = [0u8; 64];
        while reader.read_exact(&mut r).is_ok() {
            if got.send(r).is_err() {
                return;
            }
        }
    });
    let mut next = xorshift(0x0bad_cafe_f00d_1234);
    let seeds = [
        frames(hid::BROADCAST, hid::INIT, &[1; 8]),
        frames(7, hid::CBOR, &get("example.com", &[], false, false)),
        frames(7, hid::PING, &[9; 300]),
        frames(7, hid::CANCEL, &[]),
        frames(8, hid::WINK, &[]),
    ];
    for _ in 0..20_000 {
        let seed = &seeds[(next() as usize) % seeds.len()];
        let mut r = seed[(next() as usize) % seed.len()];
        for _ in 0..(next() % 3) {
            r[(next() as usize) % 64] = next() as u8;
        }
        ours.write_all(&r).unwrap();
    }
    // INIT gets past whatever half message the junk left
    let nonce = [0x5a; 8];
    ours.write_all(&frames(hid::BROADCAST, hid::INIT, &nonce)[0])
        .unwrap();
    let until = std::time::Instant::now() + Duration::from_secs(10);
    let answered = loop {
        let left = until.saturating_duration_since(std::time::Instant::now());
        match out.recv_timeout(left) {
            Ok(r)
                if r[..4] == hid::BROADCAST.to_be_bytes()
                    && r[4] == hid::INIT | 0x80
                    && r[7..15] == nonce =>
            {
                break true;
            }
            Ok(_) => {}
            Err(_) => break false,
        }
    };
    assert!(answered, "no INIT answer after the junk");
    ours.shutdown(std::net::Shutdown::Both).unwrap();
    assert!(relay.join().unwrap(), "the relay ended with an error");
}

#[test]
fn get_leaves_out_a_field_only_a_newer_version_knows() {
    use tacit_core::keys::KeyKind;
    let mut d = daemon("unknown");
    d.prompt.pins.push_back(PIN);
    let fresh = d.ask_pin("test").ok().unwrap();
    let mut o = d.open(Some(&fresh)).ok().unwrap();
    let fields: [(&str, KeyKind, &[u8]); 3] = [
        ("title", KeyKind::Index, b"bank"),
        ("password", KeyKind::Session, b"hunter2"),
        ("colour", KeyKind::Session, b"blue"),
    ];
    let e = o
        .vault
        .put([4; 16], &fields, &mut tacitd::rng::SysRng)
        .unwrap();
    tacitd::opening::save(&o, &e).unwrap();
    d.prompt.confirms.push_back(true);
    let got = handle(&mut d, &req("get", vec![(text("name"), text("bank"))]));
    let f = field(ok(&got), "fields").as_map().unwrap();
    assert_eq!(field(f, "password"), &text("hunter2"));
    assert!(f.iter().all(|(k, _)| k != &text("colour")));
    let _ = std::fs::remove_dir_all(&d.root);
}

#[test]
fn the_socket_wont_edit_a_passkey() {
    let mut d = daemon("editpk");
    d.prompt.pins.push_back(PIN);
    made(&d.ctap(&make("example.com", b"u1", "alice", &[])));
    let asked = d.prompt.asked.len();
    let fields = Value::Map(vec![(text("title"), text("x"))]);
    let got = handle(
        &mut d,
        &req(
            "edit",
            vec![
                (text("name"), text("example.com")),
                (text("fields"), fields),
            ],
        ),
    );
    let m = got.as_map().unwrap();
    assert_eq!(field(m, "ok"), &Value::Bool(false));
    assert_eq!(field(m, "err"), &text(tacitd::PASSKEY_EDIT));
    // refused before any click
    assert_eq!(d.prompt.asked.len(), asked);
    let _ = std::fs::remove_dir_all(&d.root);
}
