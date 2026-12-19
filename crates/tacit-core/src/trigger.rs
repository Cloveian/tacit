// when a device prompts for a checkpoint with no rotation due
use crate::chain::Chain;
use crate::error::Result;
use crate::vault::Vault;

// bytes, user-set. 256 KiB is a guess (todo)
pub const DEFAULT_LIMIT: usize = 256 * 1024;

// a retired device ID is 16 bytes
const RETIRED_ID: usize = 16;

// what the next commit would retire, in bytes
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Retirable {
    pub tombstones: usize,
    // every table held but the current one, before the first commit that is all of them
    pub tables: usize,
    pub retired: usize,
}

impl Retirable {
    pub fn of(vault: &Vault, chain: &Chain) -> Result<Retirable> {
        Ok(Retirable {
            tombstones: vault.tombstone_bytes()?,
            tables: chain.old_table_bytes()?,
            retired: chain.current().retired.len().saturating_mul(RETIRED_ID),
        })
    }

    pub fn total(&self) -> usize {
        self.tombstones
            .saturating_add(self.tables)
            .saturating_add(self.retired)
    }

    // past the limit, so one is worth prompting for. a vault nobody writes to never gets here
    pub fn due(&self, limit: usize) -> bool {
        self.total() > limit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_is_due_only_past_the_limit_and_the_three_add_up() {
        let r = Retirable {
            tombstones: 100,
            tables: 150,
            retired: 32,
        };
        assert_eq!(r.total(), 282);
        assert!(r.due(281) && !r.due(282) && !r.due(1000));
        assert!(!Retirable::default().due(0));
        let huge = Retirable {
            tombstones: usize::MAX,
            tables: 1,
            retired: 1,
        };
        assert_eq!(huge.total(), usize::MAX);
    }
}
