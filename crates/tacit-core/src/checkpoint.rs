// the tables that open a checkpoint with no rotation (same keys, a `next` at the current epoch) and commit one
use crate::chain::revoked_ids;
use crate::error::{Error, Result};
use crate::object::{ObjectId, VaultId};
use crate::table::{Floor, Next, SlotTable};
use crate::vv::{DeviceId, Vv};

// `cut` is what the opening device has merged. replaces an open one that never committed, and a `next` that comes out the same keeps its acks
pub fn open(vault: &VaultId, parent: &SlotTable, cut: &Vv) -> Result<SlotTable> {
    let mut t = parent.clone();
    t.ver += 1;
    t.parent = Some(parent.hash(vault)?);
    t.merged = None;
    t.next = Some(Next::over(t.epoch, cut, &t.floor));
    t.well_formed()?;
    Ok(t)
}

// commits the parent's open checkpoint with the `live` its acks name, retiring what the parent has revoked
// thats only what was revoked when it opened while every revocation rotates. a device revoked later without one gets retired too, and a device holding the opener refuses that (todo)
// with `open` the same table opens the next one over that cut, none when nothing newer came in (same `next` again)
pub fn commit(
    vault: &VaultId,
    parent: &SlotTable,
    live: Vec<ObjectId>,
    open: Option<&Vv>,
) -> Result<SlotTable> {
    let next = parent
        .next
        .clone()
        .ok_or(Error::Malformed("no checkpoint is open"))?;
    let mut t = parent.clone();
    t.ver += 1;
    t.parent = Some(parent.hash(vault)?);
    t.merged = None;
    t.floor = Floor {
        ep: next.ep,
        cut: next.cut,
        live,
    };
    t.epochs.retain(|e| e.n >= next.ep);
    let gone: Vec<DeviceId> = revoked_ids(parent).collect();
    t.devices.retain(|d| !gone.contains(&d.id));
    t.retired.extend(gone);
    t.next = open
        .map(|cut| Next::over(t.epoch, cut, &t.floor))
        .filter(|n| Some(n) != parent.next.as_ref());
    t.well_formed()?;
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::tests::sample;

    #[test]
    fn it_opens_at_the_current_epoch_over_the_floors_cut_and_replaces_an_open_one() {
        let mut parent = sample();
        parent.floor.cut = Vv::new(vec![([1; 16], 5)]);
        let cut = Vv::new(vec![([1; 16], 3), ([2; 16], 4)]);
        let t = open(&[1; 16], &parent, &cut).unwrap();
        let next = t.next.clone().unwrap();
        assert_eq!(next.ep, parent.epoch);
        assert_eq!(next.cut, Vv::new(vec![([1; 16], 5), ([2; 16], 4)]));
        assert_eq!((t.ver, t.epoch), (parent.ver + 1, parent.epoch));

        let later = Vv::new(vec![([1; 16], 5), ([2; 16], 9)]);
        let again = open(&[1; 16], &t, &later).unwrap();
        assert_eq!(again.next.unwrap().cut, later);
        assert_eq!(again.parent, Some(t.hash(&[1; 16]).unwrap()));
    }
}
