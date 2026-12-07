//! ML-DSA (FIPS 204) keys: deterministic keygen from the device seed.
//!
//! ξ (the 32-byte keygen seed) is the SLIP-10 ed25519 private key of a CAP-26 path with an
//! ML-DSA key kind (see `Bip32Path::read_cap26_mldsa`). Those paths are never accepted by the
//! ed25519/secp256k1 commands, so the ed25519 public key of ξ is never exposed.

use core::ptr::write_bytes;

use ledger_device_sdk::mldsa::MlDsaParam;
use ledger_device_sdk::sys::{cx_err_t, MLDSA_param_t, MLDSA_44, MLDSA_65, MLDSA_SEEDBYTES};

use crate::app_error::{to_result, AppError};
use crate::crypto::bip32::Bip32Path;
use crate::crypto::curves::{Curve, INTERNAL_SEED_SIZE};

const _: () = assert!(INTERNAL_SEED_SIZE == MLDSA_SEEDBYTES as usize);

extern "C" {
    // lib_cxng/src/cx_mldsa_internal.h (FIPS 204 ML-DSA.KeyGen_internal). Compiled into the
    // app by the SDK `mldsa` feature but not in the generated bindings.
    // MLDSA_keygen() is exactly this function called with a random seed.
    fn MLDSA_internal_keygen(
        pk: *mut u8,
        pk_len: usize,
        sk: *mut u8,
        sk_len: usize,
        seed: *const u8,
        param: MLDSA_param_t,
    ) -> cx_err_t;
}

const fn c_param(param: MlDsaParam) -> MLDSA_param_t {
    match param {
        MlDsaParam::MlDsa44 => MLDSA_44,
        MlDsaParam::MlDsa65 => MLDSA_65,
    }
}

/// ML-DSA secret key buffer, zeroized on drop.
pub struct MlDsaSecretKey<const N: usize>(pub [u8; N]);

impl<const N: usize> Drop for MlDsaSecretKey<N> {
    fn drop(&mut self) {
        unsafe {
            write_bytes(self, 0, 1);
        }
    }
}

/// Derives the ML-DSA key pair of `path`. `path` must come from `Bip32Path::read_cap26_mldsa`
/// with the same `param`. `pk` and `sk` must be exactly `param.pk_len()` / `param.sk_len()`.
/// ξ is zeroized when it goes out of scope (Drop of `Seed`).
pub fn derive_key_pair(
    path: &Bip32Path,
    param: MlDsaParam,
    pk: &mut [u8],
    sk: &mut [u8],
) -> Result<(), AppError> {
    let xi = Curve::Ed25519.derive_raw(path);

    let rc = unsafe {
        MLDSA_internal_keygen(
            pk.as_mut_ptr(),
            pk.len(),
            sk.as_mut_ptr(),
            sk.len(),
            xi.0.as_ptr(),
            c_param(param),
        )
    };

    to_result(rc)
}
