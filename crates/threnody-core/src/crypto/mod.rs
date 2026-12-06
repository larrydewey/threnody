//! Cryptographic building blocks. Nothing here is novel: the module only
//! composes RustCrypto / dalek / BLAKE3 primitives with explicit domain
//! separation. The BBS credentials in `crate::credential` use `zkryptium`,
//! which follows IETF drafts and has not been audited.

pub mod aead;
pub mod hybrid;
pub mod kdf;
pub mod pqsig;
pub mod rng;

/// Returns `N` bytes from the OS CSPRNG.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    use getrandom::SysRng;
    use rand_core::{Rng as RandRng, UnwrapErr};
    let mut b = [0u8; N];
    UnwrapErr(SysRng).fill_bytes(&mut b);
    b
}

/// Returns `n` bytes from the OS CSPRNG as a Vec.
pub fn random_bytes_vec(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    fill_random(&mut b);
    b
}

/// Fills `buf` from the operating system's random source.
pub fn fill_random(buf: &mut [u8]) {
    use getrandom::SysRng;
    use rand_core::{Rng as RandRng, UnwrapErr};
    UnwrapErr(SysRng).fill_bytes(buf);
}

/// Whether `a` and `b` are equal, in time that depends only on their
/// lengths: for tags and proofs an attacker may try many guesses of,
/// choosing the other inputs (a nonce, say) itself.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
