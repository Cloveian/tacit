// the system's random bytes, as the trait the core takes its randomness through
use std::convert::Infallible;

use rand_core::{TryCryptoRng, TryRng};

pub struct SysRng;

impl TryRng for SysRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        // no way to carry on without it
        if getrandom::fill(dst).is_err() {
            eprintln!("the system couldn't give random bytes");
            std::process::exit(1);
        }
        Ok(())
    }
}

impl TryCryptoRng for SysRng {}
