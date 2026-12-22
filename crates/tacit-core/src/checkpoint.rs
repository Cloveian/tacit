// the tables that open a checkpoint with no rotation (same keys, a `next` at the current epoch) and commit one
use crate::error::{Error, Result};
use crate::object::{ObjectId, VaultId};
use crate::table::{Floor, Next, SlotTable};
use crate::vv::{DeviceId, Vv};

// `cut` is what the opening device has merged. replaces an open one that never committed, and a `next` that comes out the same keeps its acks
pub fn open(vault: &VaultId, parent: &SlotTable, cut: &Vv) -> Result<SlotTable> {
    let mut t = parent.child(vault)?;
    t.next = Some(Next::over(t.epoch, cut, &t.floor));
    t.well_formed()?;
    Ok(t)
}

// what a commit needs besides its parent: the `live` every ack names, and the devices revoked in the table that opened the
// checkpoint, which `Chain::retiring` knows and the parent alone doesn't (a fork resolution can revoke without rotating)
pub struct Ready {
    pub live: Vec<ObjectId>,
    pub retire: Vec<DeviceId>,
}

// commits the parent's open checkpoint. with `open` the same table opens the next one over that cut, none when nothing
// newer came in (same `next` again)
pub fn commit(
    vault: &VaultId,
    parent: &SlotTable,
    ready: &Ready,
    open: Option<&Vv>,
) -> Result<SlotTable> {
    let next = parent
        .next
        .clone()
        .ok_or(Error::Malformed("no checkpoint is open"))?;
    let mut t = parent.child(vault)?;
    t.floor = Floor {
        ep: next.ep,
        cut: next.cut,
        live: ready.live.clone(),
    };
    t.epochs.retain(|e| e.n >= next.ep);
    t.devices.retain(|d| !ready.retire.contains(&d.id));
    t.retired.extend(ready.retire.iter().copied());
    t.next = open
        .map(|cut| Next::over(t.epoch, cut, &t.floor))
        .filter(|n| Some(n) != parent.next.as_ref());
    t.well_formed()?;
    Ok(t)
}

#[cfg(test)]
impl Ready {
    // for tests that build tables by hand: right whenever nothing was revoked between the opener and `parent`
    pub(crate) fn as_opened_by(parent: &SlotTable, live: Vec<ObjectId>) -> Ready {
        let retire = crate::chain::revoked_ids(parent).collect();
        Ready { live, retire }
    }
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
