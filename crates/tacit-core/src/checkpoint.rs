// the table that opens a checkpoint with no rotation: the same keys, a `next` at the current epoch
use crate::error::Result;
use crate::object::VaultId;
use crate::table::{Next, SlotTable};
use crate::vv::Vv;

// `cut` is what the opening device has merged. replaces an open one that never committed, and a `next` that comes out the same keeps its acks
pub fn open(vault: &VaultId, parent: &SlotTable, cut: &Vv) -> Result<SlotTable> {
    let mut t = parent.clone();
    t.ver += 1;
    t.parent = Some(parent.hash(vault)?);
    t.merged = None;
    t.next = Some(Next {
        ep: t.epoch,
        cut: cut.join(&t.floor.cut),
    });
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
