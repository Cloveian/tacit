// the request log (tacitd.md, Request log): local/log, one line per request, `time request client outcome epoch detail`.
// the detail (a site or an item) is sealed under the index key, or `-` when none was open. the last KEEP lines are kept
use std::fs;
use std::io::Write;
use std::path::Path;

use tacit_core::keys::KeyKind;
use tacit_core::object::VaultId;
use tacit_core::open::Keys;
use tacit_core::reqlog;
use tacitd::rng::SysRng;
use tacitd::{Res, hex, now, unhex};

const KEEP: usize = 1000;
// trimmed back to KEEP at this many, so most lines are just apended
const TRIM_AT: usize = 1200;

fn path(root: &Path) -> std::path::PathBuf {
    root.join("local").join("log")
}

// a client name or an outcome never has a space, so a line always splits into six
fn word(s: &str) -> String {
    let w: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .take(32)
        .collect();
    if w.is_empty() { "-".into() } else { w }
}

pub fn note(
    root: &Path,
    vault: &VaultId,
    index: &Keys,
    request: &str,
    client: &str,
    outcome: &str,
    detail: &str,
) -> Res<()> {
    let (request, client, outcome) = (word(request), word(client), word(outcome));
    // a program can name an item anything, this caps what one line adds to the file
    let detail = crate::session::clean(detail, 256);
    let said = reqlog::Line {
        time: now(),
        request: &request,
        client: &client,
        outcome: &outcome,
    };
    let newest = index
        .iter()
        .filter(|((_, k), _)| *k == KeyKind::Index)
        .max_by_key(|((ep, _), _)| *ep);
    let (epoch, sealed) = match newest {
        Some(((ep, _), key)) if !detail.is_empty() => (
            *ep,
            hex(&reqlog::seal(vault, *ep, key, &said, &detail, &mut SysRng)?),
        ),
        _ => (0, "-".into()),
    };
    let line = format!(
        "{} {request} {client} {outcome} {epoch} {sealed}\n",
        said.time
    );
    let p = path(root);
    let old = fs::read(&p).unwrap_or_default();
    let old = String::from_utf8_lossy(&old);
    let lines: Vec<&str> = old.lines().collect();
    if lines.len() >= TRIM_AT {
        let mut kept: String = lines
            .iter()
            .skip(lines.len() + 1 - KEEP)
            .map(|l| format!("{l}\n"))
            .collect();
        kept.push_str(&line);
        return tacitd::store::write_atomic(&p, kept.as_bytes());
    }
    let mut f = fs::OpenOptions::new().create(true).append(true).open(&p)?;
    // ends a line a crash cut short
    if !old.is_empty() && !old.ends_with('\n') {
        f.write_all(b"\n")?;
    }
    f.write_all(line.as_bytes())?;
    Ok(())
}

pub struct Line {
    pub time: u64,
    pub request: String,
    pub client: String,
    pub outcome: String,
    // None when its index key isn't held, or it doesn't open (the line was edited)
    pub detail: Option<String>,
}

pub fn read(root: &Path, vault: &VaultId, index: &Keys, last: usize) -> Vec<Line> {
    let text = fs::read(path(root)).unwrap_or_default();
    let text = String::from_utf8_lossy(&text);
    let lines: Vec<&str> = text.lines().collect();
    lines
        .iter()
        .skip(lines.len().saturating_sub(last))
        .filter_map(|l| {
            let w: Vec<&str> = l.split(' ').collect();
            let [time, request, client, outcome, epoch, sealed] = w.as_slice() else {
                return None;
            };
            let time: u64 = time.parse().ok()?;
            let epoch: u64 = epoch.parse().ok()?;
            let said = reqlog::Line {
                time,
                request,
                client,
                outcome,
            };
            let detail = unhex(sealed).and_then(|b| {
                let key = index.get(&(epoch, KeyKind::Index))?;
                let plain = reqlog::open(vault, epoch, key, &said, &b).ok()?;
                Some(String::from_utf8_lossy(&plain).into_owned())
            });
            Some(Line {
                time,
                request: (*request).into(),
                client: (*client).into(),
                outcome: (*outcome).into(),
                detail: if *sealed == "-" {
                    Some(String::new())
                } else {
                    detail
                },
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tacit_core::secret::Secret;

    #[test]
    fn a_line_keeps_its_detail_sealed_and_the_file_stays_bounded() {
        let root = std::env::temp_dir().join(format!("tacitd-log-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("local")).unwrap();
        let vault = [3; 16];
        let index: Keys = [((2, KeyKind::Index), Secret::new([7; 32]))].into();
        note(&root, &vault, &index, "get", "tacitctl", "ok", "bank").unwrap();
        let text = fs::read_to_string(path(&root)).unwrap();
        assert!(!text.contains("bank") && text.contains(" get tacitctl ok 2 "));
        let got = read(&root, &vault, &index, 10);
        assert_eq!(got[0].detail.as_deref(), Some("bank"));
        assert_eq!(read(&root, &vault, &Keys::new(), 10)[0].detail, None);
        for _ in 0..TRIM_AT {
            note(&root, &vault, &Keys::new(), "list", "a client", "ok", "").unwrap();
        }
        let n = fs::read_to_string(path(&root)).unwrap().lines().count();
        assert!((KEEP..=TRIM_AT).contains(&n), "{n}");
        let _ = fs::remove_dir_all(&root);
    }
}
