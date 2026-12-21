// every reader of synced bytes, picked by the first byte. none may panic, hang or blow up memory, and whatever decodes has to encode back to the same bytes
#![no_main]
use libfuzzer_sys::fuzz_target;
use tacit_core::{
    cbor, entry::Entry, keyseal::KeySeal, manifest, summary::Summary, table::SlotTable,
    tablesig::TableSig,
};

macro_rules! round_trip {
    ($t:ty, $bytes:expr, $vault:expr) => {
        if let Ok(x) = <$t>::from_bytes($bytes, $vault) {
            assert_eq!(x.to_bytes($vault).unwrap(), $bytes);
        }
    };
}

fuzz_target!(|data: &[u8]| {
    let Some((&pick, bytes)) = data.split_first() else {
        return;
    };
    // vault IDs of the composite and chain vectors, so their files decode as seeds
    let vault = &if pick & 0x80 == 0 {
        [0x11; 16]
    } else {
        [0x51; 16]
    };
    match (pick & 0x7f) % 7 {
        0 => {
            if let Ok(v) = cbor::decode(bytes) {
                assert_eq!(cbor::encode(&v).unwrap(), bytes);
            }
        }
        1 => round_trip!(KeySeal, bytes, vault),
        2 => round_trip!(Entry, bytes, vault),
        3 => round_trip!(SlotTable, bytes, vault),
        4 => round_trip!(Summary, bytes, vault),
        5 => round_trip!(TableSig, bytes, vault),
        _ => {
            // chunks() never makes an empty one, parse takes it
            if let Ok(items) = manifest::parse(bytes, vault)
                && !items.is_empty()
            {
                assert_eq!(
                    manifest::chunks(vault, &items, usize::MAX).unwrap(),
                    [bytes]
                );
            }
        }
    }
});
