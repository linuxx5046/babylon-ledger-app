//! Single output buffer for ML-DSA results (public key or signature) + GetChunk (INS 0xB0).
//!
//! The first command (GetPubKey / Sign) writes its result here and replies with the total
//! length (u16 BE). The host then reads it with GetChunk, P1 = chunk index.
//! Any other command clears it (see dispatcher). Only public data is stored here.

#[cfg(not(feature = "mldsa65"))]
use ledger_device_sdk::mldsa::MLDSA44_SIG_LEN;

#[cfg(feature = "mldsa65")]
use ledger_device_sdk::mldsa::MLDSA65_SIG_LEN;

use crate::app_error::AppError;
use crate::io::Comm;

#[cfg(not(feature = "mldsa65"))]
pub const MLDSA_OUT_LEN: usize = MLDSA44_SIG_LEN;
#[cfg(feature = "mldsa65")]
pub const MLDSA_OUT_LEN: usize = MLDSA65_SIG_LEN;

// Below the 255-byte short APDU response limit; same number of chunks as 255
// for a public key (6) and a signature (10).
const CHUNK_LEN: usize = 250;

struct MlDsaOut {
    buf: [u8; MLDSA_OUT_LEN],
    len: usize,
}

static mut OUT: MlDsaOut = MlDsaOut {
    buf: [0u8; MLDSA_OUT_LEN],
    len: 0,
};

fn out() -> &'static mut MlDsaOut {
    let out = &raw mut OUT;
    unsafe { &mut *out }
}

/// Invalidates any pending output.
pub fn clear() {
    let out = out();
    out.buf.fill(0);
    out.len = 0;
}

/// Buffer to write a result into. Call `commit` once it is complete.
pub fn buffer() -> &'static mut [u8; MLDSA_OUT_LEN] {
    &mut out().buf
}

/// Marks the first `len` bytes as the pending output and replies with `len` (u16 BE).
pub fn commit(comm: &mut Comm, len: usize) {
    out().len = len;
    comm.append(&(len as u16).to_be_bytes());
}

/// GetChunk: P1 = chunk index.
pub fn handle_get_chunk(comm: &mut Comm) -> Result<(), AppError> {
    let out = out();

    if out.len == 0 {
        return Err(AppError::BadMlDsaNoData);
    }

    let start = comm.get_apdu_metadata().p1 as usize * CHUNK_LEN;

    if start >= out.len {
        return Err(AppError::BadP1P2);
    }

    let end = core::cmp::min(start + CHUNK_LEN, out.len);
    comm.append(&out.buf[start..end]);
    Ok(())
}
