// the page's flows on one vault in memory: a laptop, a phone, and the relay between them as a map of files
use std::collections::BTreeMap;
use std::error::Error;

use ciborium::value::Value;
use getrandom::SysRng;
use rand_core::UnwrapErr;
use serde_json::{Value as Json, json};
use tacit_core::admin::sign_with_secrets;
use tacit_core::argon2::FLOOR;
use tacit_core::chain::{Chain, Offer};
use tacit_core::enroll::{EnrollIn, enroll};
use tacit_core::entry::Entry;
use tacit_core::hpke::{PrivateKey, PublicKey};
use tacit_core::keys::KeyKind;
use tacit_core::keyseal::KeySeal;
use tacit_core::login::FIELDS;
use tacit_core::object::{ObjectId, VaultId, name};
use tacit_core::open::{Keys, open_seals};
use tacit_core::secret::Secret;
use tacit_core::setup::{SetupIn, setup};
use tacit_core::table::{SignerKind, SlotTable};
use tacit_core::tablesig::public_key;
use tacit_core::totp;
use tacit_core::vault::Vault;
use tacit_core::vv::DeviceId;
use tacit_core::words::to_words;
use zeroize::Zeroizing;

pub type Res<T> = Result<T, Box<dyn Error>>;
type Rng = UnwrapErr<SysRng>;
// the sync folder, path -> bytes
type Relay = BTreeMap<String, Vec<u8>>;

// what a device holds that never leaves it, the TPM or keystore's job on a real one
struct Device {
    id: DeviceId,
    sign: Secret<32>,
    slot: PrivateKey,
    slot_pub: PublicKey,
}

impl Device {
    fn new(rng: &mut Rng) -> Device {
        let (slot, slot_pub) = PrivateKey::generate(rng);
        Device {
            id: random16(rng),
            sign: Secret::random(rng),
            slot,
            slot_pub,
        }
    }
}

pub struct Demo {
    vault: VaultId,
    password: Zeroizing<String>,
    printed: Vec<Secret<32>>,
    keys: Keys,
    laptop: Vault,
    // all the phone gets from the laptop, past the table hash from enrolment
    relay: Relay,
    // file of the last login saved
    last: Option<String>,
    // and the hash of the table it was enrolled under
    phone: Option<(Device, ObjectId)>,
    phone_vault: Option<Vault>,
}

fn random16(rng: &mut Rng) -> [u8; 16] {
    let mut b = [0u8; 16];
    rand_core::Rng::fill_bytes(rng, &mut b);
    b
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn copy_keys(keys: &Keys) -> Keys {
    keys.iter()
        .map(|(k, v)| (*k, Secret::new(*v.expose())))
        .collect()
}

fn kind_name(k: KeyKind) -> &'static str {
    match k {
        KeyKind::Index => "index",
        KeyKind::Session => "session",
        KeyKind::Uv => "uv",
        KeyKind::VaultSecret => "vault secret",
    }
}

fn key_list(keys: &Keys) -> Json {
    keys.iter()
        .map(|((ep, k), v)| json!({"epoch": ep, "kind": kind_name(*k), "key": hex(v.expose())}))
        .collect()
}

// files are named by their hash, like on disk
fn put_file(relay: &mut Relay, dir: &str, bytes: Vec<u8>) -> String {
    let path = format!("{dir}/{}", hex(&name(&bytes)));
    relay.insert(path.clone(), bytes);
    path
}

fn put_table(relay: &mut Relay, vault: &VaultId, t: &SlotTable) -> Res<Json> {
    let file = put_file(relay, "tables", t.to_bytes(vault)?);
    let devices: Vec<String> = t.devices.iter().map(|d| hex(&d.id)).collect();
    Ok(json!({"file": file, "ver": t.ver, "devices": devices}))
}

// `device` names whoever holds the slots that aren't the recovery slot
fn put_seals(
    relay: &mut Relay,
    vault: &VaultId,
    t: &SlotTable,
    device: &str,
    seals: &[KeySeal],
) -> Res<Json> {
    let mut out = Vec::new();
    for s in seals {
        let file = put_file(relay, "seals", s.to_bytes(vault)?);
        let to = if s.slot == t.recovery.slot {
            "recovery"
        } else {
            device
        };
        out.push(json!({"key": kind_name(s.kind), "to": to, "file": file, "sealed": hex(&s.ct)}));
    }
    Ok(Json::Array(out))
}

fn signer_names(t: &SlotTable) -> Vec<([u8; 16], String)> {
    let mut printed = 0;
    t.signers
        .iter()
        .map(|s| {
            let n = match s.kind {
                SignerKind::Password => "password".to_string(),
                SignerKind::Fido => "security key".to_string(),
                SignerKind::RecoveryKey => {
                    printed += 1;
                    format!("recovery key {printed}")
                }
            };
            (s.id, n)
        })
        .collect()
}

// a decodded object as JSON, byte strings as hex. what anyone holding the file can read
fn readable(v: &Value) -> Json {
    match v {
        Value::Integer(i) => i128::from(*i).to_string().parse().unwrap_or(Json::Null),
        Value::Bytes(b) => Json::String(format!("h'{}'", hex(b))),
        Value::Text(s) => Json::String(s.clone()),
        Value::Bool(b) => Json::Bool(*b),
        Value::Array(a) => a.iter().map(readable).collect(),
        Value::Map(m) => Json::Object(
            m.iter()
                .map(|(k, v)| match k {
                    Value::Text(s) => (s.clone(), readable(v)),
                    other => (readable(other).to_string(), readable(v)),
                })
                .collect(),
        ),
        Value::Tag(_, inner) => readable(inner),
        _ => Json::Null,
    }
}

impl Demo {
    // 1. the laptop makes the vault from a password
    pub fn create(password: &str) -> Res<(Demo, Json)> {
        let mut rng = UnwrapErr(SysRng);
        let vault = random16(&mut rng);
        let laptop = Device::new(&mut rng);
        let made = setup(
            &SetupIn {
                vault,
                device: laptop.id,
                device_sign: public_key(&laptop.sign),
                device_slot: laptop.slot_pub,
                password: password.as_bytes(),
                retyped: password.as_bytes(),
                argon: FLOOR,
            },
            &mut rng,
        )?;
        let keys: Keys = KeyKind::ALL
            .into_iter()
            .map(|k| ((1, k), Secret::new(*made.keys.get(k).expose())))
            .collect();
        let t = &made.table;
        let mut relay = Relay::new();
        let table = put_table(&mut relay, &vault, t)?;
        let seals = put_seals(&mut relay, &vault, t, "laptop", &made.seals)?;
        let out = json!({
            "vault": hex(&vault),
            "laptop": hex(&laptop.id),
            "argon": {"memory_mib": t.pwd.argon.m / 1024, "passes": t.pwd.argon.t, "lanes": t.pwd.argon.p, "salt": hex(&t.pwd.salt)},
            "keys": key_list(&keys),
            "recovery_keys": made.printed.iter().map(|p| to_words(p).to_string()).collect::<Vec<_>>(),
            "shares_needed": t.recovery.k,
            "signers": signer_names(t).into_iter().map(|(_, n)| n).collect::<Vec<_>>(),
            "table": table,
            "seals": seals,
        });
        let demo = Demo {
            vault,
            password: Zeroizing::new(password.to_string()),
            printed: made
                .printed
                .iter()
                .map(|p| Secret::new(*p.expose()))
                .collect(),
            laptop: Vault::new(
                vault,
                made.table,
                copy_keys(&keys),
                laptop.id,
                laptop.sign,
                0,
            ),
            keys,
            relay,
            last: None,
            phone: None,
            phone_vault: None,
        };
        Ok((demo, out))
    }

    // 2. a login typed on the laptop, sealed field by field and signed. `given` is (field, value), empty ones left out
    pub fn save(&mut self, given: &[(&str, &str)]) -> Res<Json> {
        let mut rng = UnwrapErr(SysRng);
        let mut fields = Vec::new();
        for (name, kind) in FIELDS {
            let Some((_, v)) = given.iter().find(|(n, v)| *n == name && !v.is_empty()) else {
                continue;
            };
            if name == "totp" {
                totp::seed_from_base32(v)?;
            }
            fields.push((name, kind, v.as_bytes()));
        }
        if fields.is_empty() {
            return Err("nothing typed in".into());
        }
        let id = random16(&mut rng);
        let e = self.laptop.put(id, &fields, &mut rng)?;
        let bytes = e.to_bytes(&self.vault)?;
        let size = bytes.len();
        let file = put_file(&mut self.relay, "entries", bytes);
        self.last = Some(file.clone());
        let vals: Vec<Json> = e
            .vals
            .iter()
            .map(|v| {
                let plain = given.iter().find(|(n, _)| *n == v.f).map_or("", |g| g.1);
                json!({"name": v.f, "key": kind_name(v.k), "plain": plain, "nonce": hex(&v.ct.n), "sealed": hex(&v.ct.ct)})
            })
            .collect();
        Ok(
            json!({"id": hex(&id), "fields": vals, "counter": e.n, "signature": hex(&e.sig), "file": file, "bytes": size}),
        )
    }

    // 3. everything in the sync folder, and the last login as anyone holding the file reads it
    pub fn relay(&self) -> Res<Json> {
        let files: Vec<Json> = self
            .relay
            .iter()
            .map(|(p, b)| json!({"path": p, "bytes": b.len()}))
            .collect();
        let last = match self.last.as_ref().and_then(|p| self.relay.get(p)) {
            Some(b) => readable(&ciborium::from_reader::<Value, _>(&b[..])?),
            None => Json::Null,
        };
        Ok(json!({"files": files, "login": last}))
    }

    // 4. the phone makes its own keys, the laptop seals the vault keys to it and signs the new table with the password and both recovery keys
    pub fn add_phone(&mut self) -> Res<Json> {
        let mut rng = UnwrapErr(SysRng);
        let phone = Device::new(&mut rng);
        let parent = self.laptop.table().clone();
        let made = enroll(
            &EnrollIn {
                vault: self.vault,
                parent: &parent,
                device: phone.id,
                device_sign: public_key(&phone.sign),
                device_slot: phone.slot_pub,
                keys: &self.keys,
            },
            &mut rng,
        )?;
        let sigs = sign_with_secrets(
            &self.vault,
            &parent,
            &self.keys,
            self.password.as_bytes(),
            &self.printed,
            &made.hash,
        )?;
        // what every other device does with it
        let mut chain = Chain::anchor(&self.vault, &parent.to_bytes(&self.vault)?)?;
        if !matches!(
            chain.offer(&made.table.to_bytes(&self.vault)?, &sigs)?,
            Offer::Accepted(_)
        ) {
            return Err("the new table wasn't accepted".into());
        }
        let table = put_table(&mut self.relay, &self.vault, &made.table)?;
        let names = signer_names(&parent);
        let mut signed = Vec::new();
        for s in &sigs {
            let by = names
                .iter()
                .find(|(id, _)| *id == s.signer)
                .map_or("?", |(_, n)| n.as_str());
            put_file(&mut self.relay, "sigs", s.to_bytes(&self.vault)?);
            signed.push(json!({"by": by, "sig": hex(&s.sig)}));
        }
        let seals = put_seals(
            &mut self.relay,
            &self.vault,
            &made.table,
            "phone",
            &made.seals,
        )?;
        let out = json!({
            "phone": hex(&phone.id),
            "slot_key": hex(&phone.slot_pub),
            "sign_key": hex(&public_key(&phone.sign)),
            "table": table,
            "signatures": signed,
            "seals": seals,
        });
        self.laptop.adopt(made.table, copy_keys(&self.keys));
        self.phone = Some((phone, made.hash));
        Ok(out)
    }

    // 5. the phone, with its own keys, the table hash it was enrolled under and the sync folder: open its seals, check each login's signature, decrypt
    pub fn open_on_phone(&mut self) -> Res<Json> {
        let (phone, anchor) = self.phone.as_ref().ok_or("add the phone first")?;
        let bytes = self
            .relay
            .get(&format!("tables/{}", hex(anchor)))
            .ok_or("the phone's table isn't on the relay")?;
        // the file name is only the relay's word for it
        if name(bytes) != *anchor {
            return Err("the table on the relay isn't the one the phone was enrolled under".into());
        }
        let table = SlotTable::from_bytes(bytes, &self.vault)?;
        let slot = *table
            .devices
            .iter()
            .find(|d| d.id == phone.id)
            .and_then(|d| d.slots.first())
            .ok_or("the phone isn't in the table")?;
        let mut seals = Vec::new();
        for (_, b) in self.relay.range("seals/".to_string().."seals0".to_string()) {
            seals.push(KeySeal::from_bytes(b, &self.vault)?);
        }
        let keys = open_seals(&table, &self.vault, &slot, &phone.slot, &seals)?;
        let same = keys
            .iter()
            .all(|(k, v)| self.keys.get(k).is_some_and(|w| w.expose() == v.expose()));
        let opened = json!({"slot": hex(&slot), "seals": seals.iter().filter(|s| s.slot == slot).count(), "keys": key_list(&keys), "same_as_laptop": same});
        let sign = Secret::new(*phone.sign.expose());
        let mut v = Vault::new(self.vault, table, keys, phone.id, sign, 0);
        let mut checked = Vec::new();
        for (path, b) in self
            .relay
            .range("entries/".to_string().."entries0".to_string())
        {
            let e = Entry::from_bytes(b, &self.vault)?;
            let signer = v
                .table()
                .devices
                .iter()
                .find(|d| d.id == e.dev)
                .map(|d| d.sign);
            let good = signer.is_some_and(|pk| e.verify(&self.vault, &pk).is_ok());
            let took = format!("{:?}", v.accept(e)?).to_lowercase();
            checked.push(json!({"file": path, "signature_ok": good, "result": took}));
        }
        let mut logins = Vec::new();
        for id in v.ids() {
            if let Some(r) = v.get(&id)? {
                let fields: serde_json::Map<String, Json> = r
                    .fields
                    .iter()
                    .map(|f| {
                        (
                            f.name.clone(),
                            Json::String(String::from_utf8_lossy(&f.plain).into_owned()),
                        )
                    })
                    .collect();
                logins.push(Json::Object(fields));
            }
        }
        self.phone_vault = Some(v);
        Ok(json!({"opened": opened, "entries": checked, "logins": logins}))
    }

    // 6. the TOTP code from the login the phone decrypted, at `now` (unix seconds)
    pub fn code(&self, now: u64) -> Res<Json> {
        let v = self
            .phone_vault
            .as_ref()
            .ok_or("open the vault on the phone first")?;
        for id in v.ids() {
            let Some(r) = v.get(&id)? else { continue };
            if let Some(f) = r.fields.iter().find(|f| f.name == "totp") {
                let seed = totp::seed_from_base32(&String::from_utf8_lossy(&f.plain))?;
                let code = totp::code(&seed, totp::DEFAULT, now)?;
                return Ok(
                    json!({"code": code, "remaining": totp::remaining(totp::DEFAULT, now), "period": totp::DEFAULT.period}),
                );
            }
        }
        Err("no login with a TOTP secret".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_phone_reads_what_the_laptop_typed_and_the_relay_never_sees_it() {
        let (mut d, made) = Demo::create("correct horse battery").unwrap();
        assert_eq!(made["recovery_keys"].as_array().unwrap().len(), 2);
        // RFC 6238's sha1 secret, "12345678901234567890"
        let saved = d
            .save(&[
                ("title", "bank"),
                ("username", "me@example.com"),
                ("password", "hunter2"),
                ("totp", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            ])
            .unwrap();
        assert_eq!(saved["fields"].as_array().unwrap().len(), 4);
        let relay = d.relay().unwrap().to_string();
        assert!(!relay.contains("hunter2") && !relay.contains("example"));
        assert!(relay.contains("\"password\""), "field names are readable");

        d.add_phone().unwrap();
        let opened = d.open_on_phone().unwrap();
        assert_eq!(opened["opened"]["same_as_laptop"], true);
        assert_eq!(opened["entries"][0]["signature_ok"], true);
        assert_eq!(opened["entries"][0]["result"], "merged");
        assert_eq!(opened["logins"][0]["password"], "hunter2");
        // 94287082 at 59 s in the RFC, the last six digits
        assert_eq!(d.code(59).unwrap()["code"], "287082");

        d.save(&[("title", "mail")]).unwrap();
        assert_eq!(
            d.open_on_phone().unwrap()["logins"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn the_phone_wont_take_a_swapped_table_from_the_relay() {
        let (mut d, made) = Demo::create("pw").unwrap();
        d.add_phone().unwrap();
        let (_, anchor) = d.phone.as_ref().unwrap();
        let first = d.relay[made["table"]["file"].as_str().unwrap()].clone();
        d.relay.insert(format!("tables/{}", hex(anchor)), first);
        let err = d.open_on_phone().unwrap_err().to_string();
        assert!(err.contains("enrolled under"), "{err}");
    }

    #[test]
    fn flows_out_of_order_say_what_comes_first() {
        let (mut d, _) = Demo::create("pw").unwrap();
        assert!(d.save(&[("title", "")]).is_err());
        assert!(d.open_on_phone().is_err());
        assert!(d.code(0).is_err());
    }
}
