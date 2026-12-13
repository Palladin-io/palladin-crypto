//! Operating-system randomness (`getrandom`; `crypto.getRandomValues` on wasm32).

use zeroize::Zeroizing;

use crate::PrimitiveError;

pub fn fill(buffer: &mut [u8]) -> Result<(), PrimitiveError> {
    getrandom::fill(buffer).map_err(|_| PrimitiveError::RandomGenerationFailed)
}

pub fn array<const N: usize>() -> Result<Zeroizing<[u8; N]>, PrimitiveError> {
    let mut bytes = Zeroizing::new([0_u8; N]);
    fill(bytes.as_mut())?;
    Ok(bytes)
}

/// Uniform integer in `0..bound` by rejection sampling over 32-bit draws (no modulo bias).
pub fn uniform_below(bound: u32) -> Result<u32, PrimitiveError> {
    if bound == 0 {
        return Err(PrimitiveError::InvalidParameters);
    }
    let limit = u32::MAX - (u32::MAX % bound);
    loop {
        let mut draw = [0_u8; 4];
        fill(&mut draw)?;
        let value = u32::from_le_bytes(draw);
        if value < limit {
            return Ok(value % bound);
        }
    }
}
