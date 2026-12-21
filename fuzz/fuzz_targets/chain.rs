// tables and their signatures offered to a chain anchored at the chain vector's first table. whatever comes in, offer and the questions asked of the chain afterwards must not panic
#![no_main]
use libfuzzer_sys::fuzz_target;
use tacit_core::chain::Chain;
use tacit_core::summary::Ack;
use tacit_core::table::SlotTable;
use tacit_core::tablesig::TableSig;

const VAULT: [u8; 16] = [0x51; 16];
const FIRST: &[u8] = include_bytes!(
    "../../docs/spec/vectors/chain/tables/6ec961dede37e5bad085c382d9bd04e56a0540ad7029ff7bc3abc772574edbe1"
);

// table 3, the rotation. the device's ack of the checkpoint it opens lets the commit in table 4 and what follows in
const ROTATION: &[u8] = include_bytes!(
    "../../docs/spec/vectors/chain/tables/99cbe5aa7d853f14a6e79ca572c463b88b69785ab090a47c82f2ecf128816155"
);

fn take<'a>(data: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, rest) = data.split_at_checked(n)?;
    *data = rest;
    Some(head)
}

fn len16(data: &mut &[u8]) -> Option<usize> {
    take(data, 2).map(|b| u16::from_be_bytes([b[0], b[1]]) as usize)
}

fuzz_target!(|data: &[u8]| {
    let mut chain = Chain::anchor(&VAULT, FIRST).unwrap();
    let next = SlotTable::from_bytes(ROTATION, &VAULT)
        .unwrap()
        .next
        .unwrap();
    chain.set_ack(Some(Ack {
        next: next.hash().unwrap(),
        live: vec![],
    }));
    let mut data = data;
    // records of a big-endian u16 table length, the table, a u8 signature count, then each signature behind its own u16 length
    while let Some(n) = len16(&mut data) {
        let Some(table) = take(&mut data, n) else {
            break;
        };
        let Some(&[count]) = take(&mut data, 1) else {
            break;
        };
        let mut sigs = Vec::new();
        for _ in 0..count {
            let Some(n) = len16(&mut data) else { break };
            let Some(bytes) = take(&mut data, n) else {
                break;
            };
            if let Ok(s) = TableSig::from_bytes(bytes, &VAULT) {
                sigs.push(s);
            }
        }
        let _ = chain.offer(table, &sigs);
    }
    let tabs: Vec<_> = [chain.current_hash()]
        .into_iter()
        .chain(chain.forks())
        .collect();
    let _ = chain.prune_point(&tabs);
    let _ = chain.taken();
});
