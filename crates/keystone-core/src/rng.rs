//! Tiny CryptoRng wrapper around `getrandom::fill`.
//!
//! `rand_core` 0.10 no longer ships an `OsRng` directly — generators
//! that draw from the OS are expected to wrap `getrandom`. We follow
//! the rand-team pattern of panicking on a getrandom failure, since
//! an OS RNG outage in the middle of a crypto operation is not a
//! recoverable condition and matches what `rand::rngs::OsRng` does.

use core::convert::Infallible;

/// OS-backed cryptographically secure RNG. Stateless; cheap to construct.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsRng;

impl rand_core::TryRng for OsRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(getrandom::u32().expect("OS RNG unavailable"))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(getrandom::u64().expect("OS RNG unavailable"))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::fill(dst).expect("OS RNG unavailable");
        Ok(())
    }
}

impl rand_core::TryCryptoRng for OsRng {}
