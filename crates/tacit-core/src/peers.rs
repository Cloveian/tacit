// the latest summary of each device, and what they say about an open checkpoint (vault-format-2.md "Summaries", "Commit")
use std::collections::BTreeMap;

use crate::error::Result;
use crate::object::{ObjectId, VaultId};
use crate::summary::Summary;
use crate::table::{DeviceState, Next, SlotTable};
use crate::vv::DeviceId;

#[derive(Debug, PartialEq, Eq)]
pub enum Peer {
    // now that device's latest
    Latest,
    // it has a later one, or this one again
    Older,
    // from a revoked device
    Refused,
    Waiting(&'static str),
}

#[derive(Default)]
pub struct Peers {
    latest: BTreeMap<DeviceId, Summary>,
}

impl Peers {
    // a revoked device's summary is refused
    pub fn offer(&mut self, s: Summary, vault: &VaultId, table: &SlotTable) -> Result<Peer> {
        let Some(dev) = table.devices.iter().find(|d| d.id == s.dev) else {
            return Ok(Peer::Waiting("device isn't in the table"));
        };
        s.verify(vault, &dev.sign)?;
        if dev.state == DeviceState::Revoked {
            return Ok(Peer::Refused);
        }
        if self.latest.get(&s.dev).is_some_and(|have| have.n >= s.n) {
            return Ok(Peer::Older);
        }
        self.latest.insert(s.dev, s);
        Ok(Peer::Latest)
    }

    pub fn latest(&self, dev: &DeviceId) -> Option<&Summary> {
        self.latest.get(dev)
    }

    // the table each device that isn't revoked last named, for `Chain::prune_point`. a device that hasn't published one yet holds everything up
    pub fn tabs(&self, table: &SlotTable) -> Option<Vec<ObjectId>> {
        table
            .devices
            .iter()
            .filter(|d| d.state != DeviceState::Revoked)
            .map(|d| self.latest.get(&d.id).map(|s| s.tab))
            .collect()
    }

    // where an open checkpoint stands. a commit needs every device that isn't revoked to ack it with the same `live`
    pub fn progress(&self, table: &SlotTable, next: &Next) -> Result<Progress> {
        let want = next.hash()?;
        let mut acks: Vec<(DeviceId, Option<&[ObjectId]>)> = Vec::new();
        for d in table
            .devices
            .iter()
            .filter(|d| d.state != DeviceState::Revoked)
        {
            let live = self
                .latest
                .get(&d.id)
                .and_then(|s| s.ack.as_ref())
                .filter(|a| a.next == want)
                .map(|a| a.live.as_slice());
            acks.push((d.id, live));
        }
        // the most common live list is the one the others are held up against, the lowest on a tie
        let mut counts: BTreeMap<&[ObjectId], usize> = BTreeMap::new();
        for live in acks.iter().filter_map(|(_, l)| *l) {
            *counts.entry(live).or_default() += 1;
        }
        let best = counts
            .iter()
            .max_by_key(|(live, n)| (**n, std::cmp::Reverse(**live)))
            .map(|(live, _)| *live);
        let blocking: Vec<DeviceId> = acks
            .iter()
            .filter(|(_, l)| *l != best || l.is_none())
            .map(|(d, _)| *d)
            .collect();
        Ok(Progress {
            live: best.filter(|_| blocking.is_empty()).map(<[_]>::to_vec),
            blocking,
        })
    }
}

pub struct Progress {
    // what the commit's floor names, once nothing blocks it
    pub live: Option<Vec<ObjectId>>,
    // devices that haven't acked this checkpoint, or acked another manifest than most
    pub blocking: Vec<DeviceId>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::Secret;
    use crate::summary::Ack;
    use crate::table::Device;
    use crate::table::tests::sample;
    use crate::tablesig::public_key;
    use crate::vv::Vv;

    const VAULT: VaultId = [1; 16];

    fn seed(d: u8) -> Secret<32> {
        Secret::new([d; 32])
    }

    // devices 1, 2 and 3 active, 4 revoked
    fn table() -> SlotTable {
        let mut t = sample();
        t.devices = (1..=4u8)
            .map(|d| Device {
                id: [d; 16],
                sign: public_key(&seed(d)),
                slots: vec![],
                state: if d == 4 {
                    DeviceState::Revoked
                } else {
                    DeviceState::Active
                },
            })
            .collect();
        t.next = Some(Next {
            ep: 2,
            cut: Vv::default(),
        });
        t
    }

    fn summary(d: u8, n: u64, ack: Option<Ack>) -> Summary {
        Summary::sign(&seed(d), &VAULT, [d; 16], n, [7; 32], ack, 0).unwrap()
    }

    #[test]
    fn a_summary_with_a_broken_signature_or_the_wrong_signer_is_an_error_and_counts_for_nothing() {
        let t = table();
        let mut peers = Peers::default();
        let mut bad = summary(1, 5, None);
        bad.sig[0] ^= 1;
        assert!(peers.offer(bad, &VAULT, &t).is_err());
        let mut wrong = summary(1, 6, None);
        wrong.dev = [2; 16];
        assert!(peers.offer(wrong, &VAULT, &t).is_err());
        assert!(peers.latest(&[1; 16]).is_none() && peers.latest(&[2; 16]).is_none());
    }

    fn ack(t: &SlotTable, live: &[u8]) -> Option<Ack> {
        Some(Ack {
            next: t.next.as_ref().unwrap().hash().unwrap(),
            live: live.iter().map(|b| [*b; 32]).collect(),
        })
    }

    #[test]
    fn only_the_highest_n_of_a_device_stays_and_a_revoked_one_is_refused() {
        let t = table();
        let mut p = Peers::default();
        assert_eq!(p.offer(summary(1, 5, None), &VAULT, &t), Ok(Peer::Latest));
        assert_eq!(p.offer(summary(1, 3, None), &VAULT, &t), Ok(Peer::Older));
        assert_eq!(p.offer(summary(1, 5, None), &VAULT, &t), Ok(Peer::Older));
        assert_eq!(p.offer(summary(1, 6, None), &VAULT, &t), Ok(Peer::Latest));
        assert_eq!(p.latest(&[1; 16]).unwrap().n, 6);
        assert_eq!(p.offer(summary(4, 1, None), &VAULT, &t), Ok(Peer::Refused));
        assert!(p.latest(&[4; 16]).is_none());
        assert!(matches!(
            p.offer(summary(9, 1, None), &VAULT, &t),
            Ok(Peer::Waiting(_))
        ));
        // signed by the wrong device's key
        let mut forged = summary(2, 1, None);
        forged.dev = [3; 16];
        assert!(p.offer(forged, &VAULT, &t).is_err());
    }

    #[test]
    fn the_tabs_wait_for_every_device_that_isnt_revoked() {
        let t = table();
        let mut p = Peers::default();
        assert_eq!(p.tabs(&t), None);
        for d in 1..=2 {
            p.offer(summary(d, 1, None), &VAULT, &t).unwrap();
        }
        assert_eq!(p.tabs(&t), None);
        p.offer(summary(3, 1, None), &VAULT, &t).unwrap();
        assert_eq!(p.tabs(&t), Some(vec![[7; 32]; 3]));
    }

    #[test]
    fn a_commit_waits_for_every_device_that_isnt_revoked_to_ack_the_same_thing() {
        let t = table();
        let next = t.next.clone().unwrap();
        let mut p = Peers::default();
        let none = p.progress(&t, &next).unwrap();
        assert_eq!(none.blocking, vec![[1; 16], [2; 16], [3; 16]]);
        assert!(none.live.is_none());

        p.offer(summary(1, 1, ack(&t, &[5])), &VAULT, &t).unwrap();
        p.offer(summary(2, 1, ack(&t, &[5])), &VAULT, &t).unwrap();
        let two = p.progress(&t, &next).unwrap();
        assert_eq!(two.blocking, vec![[3; 16]]);
        assert!(two.live.is_none());

        // an ack of another checkpoint doesn't count
        let mut other = t.clone();
        other.next.as_mut().unwrap().ep = 3;
        p.offer(summary(3, 1, ack(&other, &[5])), &VAULT, &t)
            .unwrap();
        assert_eq!(p.progress(&t, &next).unwrap().blocking, vec![[3; 16]]);

        // the same checkpoint with another manifest: the odd one out blocks
        p.offer(summary(3, 2, ack(&t, &[6])), &VAULT, &t).unwrap();
        let odd = p.progress(&t, &next).unwrap();
        assert_eq!(odd.blocking, vec![[3; 16]]);
        assert!(odd.live.is_none());

        p.offer(summary(3, 3, ack(&t, &[5])), &VAULT, &t).unwrap();
        let done = p.progress(&t, &next).unwrap();
        assert!(done.blocking.is_empty());
        assert_eq!(done.live, Some(vec![[5; 32]]));
    }
}
