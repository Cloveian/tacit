// what tacitd holds between requests and what each request does with it (tacitd.md, Session, Prompts and The virtual key)
use std::path::PathBuf;
use std::time::{Duration, Instant};

use rand_core::Rng;
use tacit_core::keys::KeyKind;
use tacit_core::open::{Keys, copy_keys};
use tacit_core::passkey::{self, AT, BE, BS, Passkey, UP, UV};
use tacit_core::secret::Secret;
use tacit_core::table::DeviceState;
use tacitd::opening::{self, Open};
use tacitd::rng::SysRng;
use zeroize::{Zeroize, Zeroizing};

use crate::ctap::{self, Request, UserOut};
use crate::prompt::{Prompter, Said};

const IDLE: Duration = Duration::from_secs(5 * 60);
const CAP: Duration = Duration::from_secs(60 * 60);
// CTAP 2.1, 6.3
const NEXT_WITHIN: Duration = Duration::from_secs(30);
const TRIES: usize = 3;
// prompts in any minute, the socket and the browsers each their own. probably enough for a person, but not sure (todo)
const LIMIT: usize = 20;
const LIMIT_WINDOW: Duration = Duration::from_secs(60);
// chromium's relying party when all it wants is a touch
const DUMMY: &str = ".dummy";
// CTAP1_ERR_OTHER, for a vault that couldn't be read or written
const OTHER: u8 = 0x7f;

struct Held {
    keys: Keys,
    sign: Secret<32>,
    opened: Instant,
    used: Instant,
}

// what one PIN gave a request: every key the slot opens, the UV key too, gone with the request
pub struct Fresh {
    keys: Keys,
    sign: Secret<32>,
}

// where a request came from: a browser through the virtual key, or a program on the socket
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Browser,
    Socket,
}

pub struct Daemon<P> {
    pub root: PathBuf,
    pub prompt: P,
    index: Keys,
    session: Option<Held>,
    // GetNextAssertion answers left, user names in them
    next: Vec<Zeroizing<Vec<u8>>>,
    next_until: Option<Instant>,
    // an admin command has the folder (tacitd.md, Socket API, pause): nothing is answered from it till it's back
    pub paused: bool,
    // which budget a prompt counts against, and when each one's prompts opened (the rate limit)
    origin: Origin,
    recent_browser: std::collections::VecDeque<Instant>,
    recent_socket: std::collections::VecDeque<Instant>,
    // the index slot didn't open, or only at an older epoch (revoked): not tried or logged again till a restart
    skip_index_slot: bool,
}

// a request that stops: the CTAP status, or the socket's error text
pub enum Stop {
    Status(u8),
    Said(String),
    // refused by the rate limit, logged as `limited` so a program asking over and over shows up as that
    Limited(String),
}

impl From<Box<dyn std::error::Error>> for Stop {
    fn from(e: Box<dyn std::error::Error>) -> Stop {
        eprintln!("tacitd: {e}");
        Stop::Said(e.to_string())
    }
}

impl From<tacit_core::error::Error> for Stop {
    fn from(e: tacit_core::error::Error) -> Stop {
        Stop::from(Box::<dyn std::error::Error>::from(e))
    }
}

// the request log's outcome for a CTAP status
fn outcome(status: u8) -> &'static str {
    match status {
        ctap::OK => "ok",
        ctap::OPERATION_DENIED => "no",
        ctap::KEEPALIVE_CANCEL => "cancelled",
        ctap::NO_CREDENTIALS => "none",
        ctap::CREDENTIAL_EXCLUDED => "excluded",
        _ => "error",
    }
}

impl Stop {
    pub fn outcome(&self) -> &'static str {
        match self {
            Stop::Status(s) => outcome(*s),
            Stop::Said(_) => "error",
            Stop::Limited(_) => "limited",
        }
    }

    fn status(self) -> u8 {
        match self {
            Stop::Status(s) => s,
            Stop::Said(_) | Stop::Limited(_) => OTHER,
        }
    }

    pub fn text(self) -> String {
        match self {
            Stop::Said(t) | Stop::Limited(t) => t,
            Stop::Status(ctap::OPERATION_DENIED) => "you said no".into(),
            Stop::Status(s) => format!("stopped ({s:#04x})"),
        }
    }
}

// site or program text for a prompt or the log, minus control chars (a newline faking a second line, a terminal escape) and bidi overrides
pub fn clean(s: &str, max: usize) -> String {
    let mut kept = s.chars().filter(|c| !c.is_control() && !tacitd::bidi(*c));
    let mut out: String = kept.by_ref().take(max).collect();
    if kept.next().is_some() {
        out.push('…');
    }
    out
}

fn kinds(keys: &Keys, kind: KeyKind) -> Keys {
    keys.iter()
        .filter(|((_, k), _)| *k == kind)
        .map(|(at, v)| (*at, v.copied()))
        .collect()
}

pub struct Found {
    pub id: [u8; 16],
    pub passkey: Passkey,
    pub uv: bool,
}

// a sign-in reads every passkey for the site, names included
impl Drop for Found {
    fn drop(&mut self) {
        self.passkey.zeroize();
    }
}

// the passkeys for a relying party, from whatever the index says. from_fields over is_passkey, one with a conflicted rp can't sign in
pub fn passkeys(o: &Open, rp: &str) -> Result<Vec<Found>, Stop> {
    let mut out = Vec::new();
    for id in o.vault.ids() {
        let Some(r) = o.vault.get(&id)? else { continue };
        let Some(passkey) = Passkey::from_fields(&r.fields) else {
            continue;
        };
        // in a Found straight away, so another site's passkey is wiped as it drops too
        let mut f = Found {
            id,
            passkey,
            uv: false,
        };
        if f.passkey.rp == rp {
            f.uv = o.vault.kinds(&id).contains(&("key".into(), KeyKind::Uv));
            out.push(f);
        }
    }
    Ok(out)
}

fn private_key(o: &Open, id: &[u8; 16]) -> Result<Option<Secret<32>>, Stop> {
    let Some(r) = o.vault.get(id)? else {
        return Ok(None);
    };
    let mut keys = r.fields.iter().filter(|f| f.name == "key");
    Ok(match (keys.next(), keys.next()) {
        (Some(k), None) if k.plain.len() == 32 => {
            Some(Secret::build(|b| b.copy_from_slice(&k.plain)))
        }
        _ => None,
    })
}

// BS: the kind sits in a slot that isn't this device's, another device's or the recovery slot (tacitd.md, authenticatorMakeCredential)
fn backed_up(o: &Open, kind: KeyKind) -> u8 {
    let table = o.vault.table();
    let me = o.vault.device();
    let mine: Vec<_> = table
        .devices
        .iter()
        .filter(|d| d.id == me)
        .flat_map(|d| d.slots.clone())
        .collect();
    let elsewhere = table
        .slots
        .iter()
        .any(|s| s.keys.contains(&kind) && !mine.contains(&s.id));
    if elsewhere { BS } else { 0 }
}

// what every silent check gets: random bytes shapeed as a DER signature
fn junk_signature() -> Vec<u8> {
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    SysRng.fill_bytes(&mut r);
    SysRng.fill_bytes(&mut s);
    for x in [&mut r, &mut s] {
        // positive and not padded, so it is a well-formed INTEGER
        x[0] = (x[0] & 0x7f) | 0x01;
    }
    [&[0x30, 0x44, 0x02, 0x20][..], &r, &[0x02, 0x20], &s].concat()
}

impl<P: Prompter> Daemon<P> {
    pub fn new(root: PathBuf, prompt: P) -> Daemon<P> {
        Daemon {
            root,
            prompt,
            index: Keys::new(),
            session: None,
            next: Vec::new(),
            next_until: None,
            skip_index_slot: false,
            paused: false,
            origin: Origin::Socket,
            recent_browser: std::collections::VecDeque::new(),
            recent_socket: std::collections::VecDeque::new(),
        }
    }

    pub fn expire(&mut self) {
        let now = Instant::now();
        if self
            .session
            .as_ref()
            .is_some_and(|s| now >= s.used + IDLE || now >= s.opened + CAP)
        {
            self.session = None;
        }
    }

    // the index stays (design.md, Invariants)
    pub fn drop_session(&mut self) {
        self.session = None;
    }

    pub fn lock(&mut self) {
        self.index.clear();
        self.session = None;
        self.next.clear();
    }

    pub fn index_open(&self) -> bool {
        !self.index.is_empty()
    }

    pub fn session_left(&self) -> Option<Duration> {
        let now = Instant::now();
        self.session.as_ref().map(|s| {
            (s.used + IDLE)
                .min(s.opened + CAP)
                .saturating_duration_since(now)
        })
    }

    fn said<T>(&self, s: Said<T>) -> Result<T, Stop> {
        match s {
            Said::Yes(t) => Ok(t),
            Said::No => Err(Stop::Status(ctap::OPERATION_DENIED)),
            Said::Cancelled => Err(Stop::Status(ctap::KEEPALIVE_CANCEL)),
        }
    }

    pub fn confirm(&mut self, desc: &str) -> Result<(), Stop> {
        self.may_prompt()?;
        let s = self.prompt.confirm(desc);
        self.said(s)
    }

    // right before any prompt (and an export's password check), counted against its origin's budget and refused once that's full
    pub fn may_prompt(&mut self) -> Result<(), Stop> {
        if self.within_limit(self.origin) {
            Ok(())
        } else {
            Err(Stop::Limited(format!(
                "already {LIMIT} prompts in the last minute from {}, try again in a minute (the rate limit)",
                match self.origin {
                    Origin::Browser => "the browsers",
                    Origin::Socket => "programs on the socket",
                }
            )))
        }
    }

    // the PIN, up to three tries. it opens the slot again, so it is an unlock too and restarts both timeouts
    pub fn ask_pin(&mut self, desc: &str) -> Result<Fresh, Stop> {
        self.may_prompt()?;
        let mut error: Option<String> = None;
        for _ in 0..TRIES {
            let pin = self.prompt.pin(desc, error.as_deref());
            let pin = self.said(pin)?;
            match opening::unlock(&self.root, pin.as_bytes()) {
                Ok((keys, sign)) => {
                    self.index = kinds(&keys, KeyKind::Index);
                    let now = Instant::now();
                    self.session = Some(Held {
                        keys: kinds(&keys, KeyKind::Session),
                        sign: sign.copied(),
                        opened: now,
                        used: now,
                    });
                    return Ok(Fresh { keys, sign });
                }
                Err(e) => error = Some(e.to_string()),
            }
        }
        Err(Stop::Said(error.unwrap_or_default()))
    }

    // the folder as it is now, with what this request may use. this counts as using the session
    pub fn open(&mut self, fresh: Option<&Fresh>) -> Result<Open, Stop> {
        self.open_for(fresh, true)
    }

    // held keys stop at the index, so the session's 5 minutes keep running
    pub fn open_index(&mut self, fresh: Option<&Fresh>) -> Result<Open, Stop> {
        self.open_for(fresh, false)
    }

    fn open_for(&mut self, fresh: Option<&Fresh>, session: bool) -> Result<Open, Stop> {
        let (keys, sign) = match fresh {
            Some(f) => (copy_keys(&f.keys), Some(f.sign.copied())),
            None => {
                let mut keys = copy_keys(&self.index);
                let held = self.session.as_mut().filter(|_| session);
                let sign = held.map(|s| {
                    keys.extend(copy_keys(&s.keys));
                    s.used = Instant::now();
                    s.sign.copied()
                });
                (keys, sign)
            }
        };
        let o = opening::open_with(&self.root, keys, sign)?;
        let ep = o.vault.table().epoch;
        // another device rotated, the index slot has the new epoch's index
        if fresh.is_none() && !o.vault.holds_epoch(ep) {
            self.index_from_device();
            if self.index.keys().any(|(e, _)| *e == ep) {
                return self.open_for(None, session);
            }
            // a revoked or suspended device: its slot still opens, just never at the new epoch. an active one is only
            // waiting for the new seals to sync, so it tries again
            let me = o.vault.device();
            let active = o
                .vault
                .table()
                .devices
                .iter()
                .any(|d| d.id == me && d.state == DeviceState::Active);
            if !active {
                self.skip_index_slot = true;
            }
        }
        Ok(o)
    }

    // the PIN when the session's gone, a click when its open
    pub fn for_session(&mut self, desc: &str) -> Result<Option<Fresh>, Stop> {
        if self.session.is_some() {
            self.confirm(desc)?;
            Ok(None)
        } else {
            self.ask_pin(desc).map(Some)
        }
    }

    pub fn index_from_device(&mut self) {
        if self.skip_index_slot {
            return;
        }
        match opening::open_index_slot(&self.root) {
            // only the index, whatever else the table seals to the slot
            Ok(Some(keys)) => self.index = kinds(&keys, KeyKind::Index),
            Ok(None) => {}
            Err(e) => {
                eprintln!(
                    "tacitd: the index slot didn't open ({e}), it isn't tried again till a restart"
                );
                self.skip_index_slot = true;
            }
        }
    }

    // every key goes, what the admin command changes is read afresh after
    pub fn pause(&mut self) {
        self.lock();
        self.paused = true;
    }

    // a new password or epoch can change what the index slot holds
    pub fn resume(&mut self) {
        self.paused = false;
        self.skip_index_slot = false;
        self.index_from_device();
    }

    pub fn for_index(&mut self, desc: &str) -> Result<Option<Fresh>, Stop> {
        if !self.index_open() {
            self.index_from_device();
        }
        if self.index_open() {
            Ok(None)
        } else {
            self.ask_pin(desc).map(Some)
        }
    }

    pub fn ctap(&mut self, msg: &[u8]) -> Vec<u8> {
        if self.paused {
            return vec![OTHER];
        }
        self.expire();
        let req = ctap::parse(msg);
        if req != Ok(Request::GetNextAssertion) {
            self.next.clear();
        }
        let req = match req {
            Ok(r) => r,
            Err(code) => return vec![code],
        };
        let noted = match &req {
            Request::MakeCredential(m) => Some(("make", format!("{} {}", m.rp, m.username))),
            Request::GetAssertion(g) if g.up => Some(("sign-in", g.rp.clone())),
            Request::GetAssertion(g) => Some(("silent", g.rp.clone())),
            Request::Reset => Some(("reset", String::new())),
            _ => None,
        };
        // any program running as you can talk to the virtual key too, so its prompts are limited like the socket's
        self.origin = Origin::Browser;
        let got = match req {
            Request::GetInfo => Ok(ctap::info(&passkey::AAGUID)),
            Request::MakeCredential(m) => self.make_credential(&m),
            Request::GetAssertion(g) => self.get_assertion(&g),
            Request::GetNextAssertion => self.get_next(),
            Request::Reset => Err(Stop::Status(ctap::OPERATION_DENIED)),
            Request::Other => Err(Stop::Status(ctap::INVALID_COMMAND)),
        };
        let said = match &got {
            Ok(_) => "ok",
            Err(s) => s.outcome(),
        };
        let out = got.unwrap_or_else(|s| vec![s.status()]);
        if let Some((request, detail)) = noted {
            self.note(request, "virtual-key", said, &detail);
        }
        out
    }

    // a line in the request log. a log that can't be written doesn't stop the request
    pub fn note(&self, request: &str, client: &str, outcome: &str, detail: &str) {
        let got = tacitd::device::ids(&self.root).and_then(|(vault, _)| {
            crate::log::note(
                &self.root,
                &vault,
                &self.index,
                request,
                client,
                outcome,
                detail,
            )
        });
        if let Err(e) = got {
            eprintln!("tacitd: couldn't write the request log: {e}");
        }
    }

    pub fn log_lines(&self, last: usize) -> Vec<crate::log::Line> {
        match tacitd::device::ids(&self.root) {
            Ok((vault, _)) => crate::log::read(&self.root, &vault, &self.index, last),
            Err(_) => vec![],
        }
    }

    // counts one when it's under LIMIT in the last minute, a refused one doesn't count
    pub fn within_limit(&mut self, from: Origin) -> bool {
        let now = Instant::now();
        let recent = match from {
            Origin::Browser => &mut self.recent_browser,
            Origin::Socket => &mut self.recent_socket,
        };
        while recent
            .front()
            .is_some_and(|t| now.duration_since(*t) >= LIMIT_WINDOW)
        {
            recent.pop_front();
        }
        if recent.len() >= LIMIT {
            return false;
        }
        recent.push_back(now);
        true
    }

    pub fn set_origin(&mut self, from: Origin) {
        self.origin = from;
    }

    fn make_credential(&mut self, m: &ctap::MakeCredential) -> Result<Vec<u8>, Stop> {
        if !m.es256 {
            return Err(Stop::Status(ctap::UNSUPPORTED_ALGORITHM));
        }
        if m.pin_probe {
            return Err(Stop::Status(ctap::PIN_NOT_SET));
        }
        // Chromium asking for a touch: answered, nothing kept
        if m.rp == DUMMY {
            self.confirm("A browser wants a touch of the Tacit key.")?;
            let key = passkey::new_key(&mut SysRng);
            let cose = passkey::cose_public(&key)?;
            let ad = passkey::auth_data(&m.rp, UP | AT, Some((&[0; 16], &cose)));
            return Ok(ctap::made(ad));
        }
        let excluded = |o: &Open| -> Result<bool, Stop> {
            Ok(passkeys(o, &m.rp)?
                .iter()
                .any(|f| m.exclude.contains(&f.passkey.cred.to_vec())))
        };
        if !self.index_open() {
            self.index_from_device();
        }
        if self.index_open() && !m.exclude.is_empty() {
            let o = self.open_index(None)?;
            if excluded(&o)? {
                self.confirm(&format!(
                    "{} already has a passkey in Tacit for this account. Tell the site so?",
                    clean(&m.rp, 253)
                ))?;
                return Err(Stop::Status(ctap::CREDENTIAL_EXCLUDED));
            }
        }
        let fresh = self.ask_pin(&format!(
            "Make a passkey for {} as {}?\n\nThe site's name comes from the browser's request. Enter your Tacit PIN.",
            clean(&m.rp, 253),
            if m.username.is_empty() { "(no name)".into() } else { clean(&m.username, 64) }
        ))?;
        let mut o = self.open(Some(&fresh))?;
        if excluded(&o)? {
            return Err(Stop::Status(ctap::CREDENTIAL_EXCLUDED));
        }
        let p = Passkey::new(&m.rp, &m.user, &m.username, &m.display, &mut SysRng)?;
        let key = passkey::new_key(&mut SysRng);
        let mut id = [0u8; 16];
        SysRng.fill_bytes(&mut id);
        let e = o.vault.put(id, &p.fields(&key, true), &mut SysRng)?;
        opening::save(&o, &e)?;
        let flags = UP | UV | BE | AT | backed_up(&o, KeyKind::Uv);
        let cose = passkey::cose_public(&key)?;
        Ok(ctap::made(passkey::auth_data(
            &m.rp,
            flags,
            Some((&p.cred, &cose)),
        )))
    }

    fn get_assertion(&mut self, g: &ctap::GetAssertion) -> Result<Vec<u8>, Stop> {
        if g.pin_probe {
            return Err(Stop::Status(ctap::PIN_NOT_SET));
        }
        let mut fresh = self.for_index(&format!(
            "Unlock Tacit to sign in to {}.\n\nThe site's name comes from the browser's request. Enter your Tacit PIN.",
            clean(&g.rp, 253)
        ))?;
        // a silent check only reads the index, so it never keeps the session going
        let o = if g.up {
            self.open(fresh.as_ref())?
        } else {
            self.open_index(fresh.as_ref())?
        };
        let mut found = passkeys(&o, &g.rp)?;
        if !g.allow.is_empty() {
            found.retain(|f| g.allow.contains(&f.passkey.cred.to_vec()));
        }
        let Some(first) = found.first() else {
            return Err(Stop::Status(ctap::NO_CREDENTIALS));
        };
        if !g.up {
            let kind = if first.uv {
                KeyKind::Uv
            } else {
                KeyKind::Session
            };
            let ad = passkey::auth_data(&g.rp, BE | backed_up(&o, kind), None);
            // never a real signature without a click: Firefox only reads which credential answered
            return Ok(ctap::assertion(
                &first.passkey.cred,
                ad,
                junk_signature(),
                None,
                None,
            ));
        }
        let what = match found.as_slice() {
            [one] => format!(
                "Sign in to {} as {}?",
                clean(&g.rp, 253),
                if one.passkey.username.is_empty() {
                    "(no name)".into()
                } else {
                    clean(&one.passkey.username, 64)
                }
            ),
            many => format!(
                "Sign in to {}? The browser asks which of {} passkeys next.",
                clean(&g.rp, 253),
                many.len()
            ),
        };
        let o = if fresh.is_some() {
            o
        } else if g.uv || self.session.is_none() || found.iter().any(|f| f.uv) {
            fresh = Some(self.ask_pin(&format!(
                "{what}\n\nThe site's name comes from the browser's request. Enter your Tacit PIN."
            ))?);
            self.open(fresh.as_ref())?
        } else {
            self.confirm(&format!(
                "{what}\n\nThe site's name comes from the browser's request."
            ))?;
            o
        };
        let verified = fresh.is_some();
        let count = found.len();
        let mut out = Vec::new();
        for (i, f) in found.iter().enumerate() {
            let kind = if f.uv { KeyKind::Uv } else { KeyKind::Session };
            let flags = UP | BE | backed_up(&o, kind) | if verified { UV } else { 0 };
            let ad = passkey::auth_data(&g.rp, flags, None);
            let key = private_key(&o, &f.id)?.ok_or(Stop::Status(OTHER))?;
            let sig = passkey::sign(&key, &ad, &g.cdh)?;
            let user = g.allow.is_empty().then(|| UserOut {
                id: &f.passkey.user,
                name: verified.then_some(f.passkey.username.as_str()),
                display: verified.then_some(f.passkey.display.as_str()),
            });
            let n = (i == 0 && count > 1).then_some(count);
            out.push(ctap::assertion(&f.passkey.cred, ad, sig, user, n));
        }
        let first = out.remove(0);
        if !out.is_empty() {
            self.next = out.into_iter().map(Zeroizing::new).collect();
            self.next_until = Some(Instant::now() + NEXT_WITHIN);
        }
        Ok(first)
    }

    fn get_next(&mut self) -> Result<Vec<u8>, Stop> {
        let in_time = self.next_until.is_some_and(|t| Instant::now() < t);
        if !in_time || self.next.is_empty() {
            self.next.clear();
            return Err(Stop::Status(ctap::NOT_ALLOWED));
        }
        Ok(std::mem::take(&mut *self.next.remove(0)))
    }

    #[cfg(test)]
    pub fn age(&mut self, by: Duration) {
        if let Some(s) = self.session.as_mut() {
            s.used -= by;
            s.opened -= by;
        }
        if let Some(t) = self.next_until.as_mut() {
            *t -= by;
        }
    }

    #[cfg(test)]
    pub fn forget_limits(&mut self) {
        self.recent_browser.clear();
        self.recent_socket.clear();
    }

    // the index as another device's rotation leaves it, an epoch back
    #[cfg(test)]
    pub fn index_behind(&mut self) {
        self.index = self
            .index
            .iter()
            .map(|((ep, k), v)| ((ep - 1, *k), v.copied()))
            .collect();
    }
}
