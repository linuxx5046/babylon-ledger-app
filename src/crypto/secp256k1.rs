use core::ptr::write_bytes;

use crate::io::Comm;
use ledger_device_sdk::sys::{
    cx_ecfp_private_key_t, cx_ecfp_public_key_t, cx_err_t, cx_md_t, CX_ECCINFO_PARITY_ODD, CX_LAST,
    CX_NONE, CX_RND_TRNG,
};

use crate::app_error::{to_result, AppError};
use crate::crypto::bip32::Bip32Path;
use crate::crypto::curves::Curve;
use crate::crypto::key_pair::InternalKeyPair;
use crate::crypto::types::SizeT;
use crate::sign::sign_outcome::SignOutcome;

const PUB_KEY_TYPE_UNCOMPRESSED: u8 = 0x04;
const PUB_KEY_TYPE_COMPRESSED_Y_EVEN: u8 = 0x02;
const PUB_KEY_TYPE_COMPRESSED_Y_ODD: u8 = 0x03;
const PUB_KEY_UNCOMPRESSED_LEN: usize = 65;
const PUB_KEY_COMPRESSED_LEN: usize = 33;
const PUB_KEY_X_COORDINATE_SIZE: usize = 32;
const PUB_KEY_UNCOMPRESSED_LAST_BYTE: usize = 64;
const DER_MAX_LEN: usize = 72;
const SIGNATURE_COMPONENT_LEN: usize = 32;
pub const SECP256K1_PUBLIC_KEY_LEN: usize = PUB_KEY_COMPRESSED_LEN;

pub struct KeyPairSecp256k1 {
    origin: InternalKeyPair,
}

impl Drop for KeyPairSecp256k1 {
    fn drop(&mut self) {
        unsafe {
            write_bytes(self, 0, 1);
        }
    }
}

impl From<InternalKeyPair> for KeyPairSecp256k1 {
    fn from(key_pair: InternalKeyPair) -> Self {
        Self { origin: key_pair }
    }
}

fn validate_secp256k1_public_key(pub_key: &cx_ecfp_public_key_t) -> Result<(), AppError> {
    if pub_key.W_len != PUB_KEY_UNCOMPRESSED_LEN {
        return Err(AppError::BadSecp256k1PublicKeyLen);
    }

    if pub_key.W[0] != PUB_KEY_TYPE_UNCOMPRESSED {
        return Err(AppError::BadSecp256k1PublicKeyType);
    }

    Ok(())
}

/// Converts a DER ECDSA signature `30 || L || 02 || Lr || r || 02 || Ls || s` into r and s,
/// 32 bytes each (big endian).
fn der_to_r_s(
    der: &[u8],
) -> Result<([u8; SIGNATURE_COMPONENT_LEN], [u8; SIGNATURE_COMPONENT_LEN]), AppError> {
    if der.len() < 2 || der[0] != 0x30 || der[1] as usize != der.len() - 2 {
        return Err(AppError::BadSDKResponse);
    }

    let (r, rest) = der_integer(&der[2..])?;
    let (s, rest) = der_integer(rest)?;

    if !rest.is_empty() {
        return Err(AppError::BadSDKResponse);
    }

    Ok((r, s))
}

/// Reads one DER INTEGER (`02 || len || value`) and returns it left-padded to 32 bytes, plus the
/// remaining bytes. DER integers are minimal: 33 bytes with a leading 0x00 when the high bit is set,
/// and fewer than 32 bytes when the value starts with zero bytes. Both cases happen with random k.
fn der_integer(data: &[u8]) -> Result<([u8; SIGNATURE_COMPONENT_LEN], &[u8]), AppError> {
    if data.len() < 2 || data[0] != 0x02 {
        return Err(AppError::BadSDKResponse);
    }

    let len = data[1] as usize;
    let value = data.get(2..2 + len).ok_or(AppError::BadSDKResponse)?;

    let first = value.iter().position(|&b| b != 0).unwrap_or(value.len());
    let value = &value[first..];

    if value.len() > SIGNATURE_COMPONENT_LEN {
        return Err(AppError::BadSDKResponse);
    }

    let mut out = [0u8; SIGNATURE_COMPONENT_LEN];
    out[SIGNATURE_COMPONENT_LEN - value.len()..].copy_from_slice(value);

    Ok((out, &data[2 + len..]))
}

extern "C" {
    pub fn cx_ecdsa_sign_no_throw(
        pvkey: *const cx_ecfp_private_key_t,
        mode: u32,
        hashID: cx_md_t,
        hash: *const u8,
        hash_len: SizeT,
        sig: *mut u8,
        sig_len: *mut SizeT,
        info: *mut u32,
    ) -> cx_err_t;
}

impl KeyPairSecp256k1 {
    pub fn derive(path: &Bip32Path) -> Result<Self, AppError> {
        let pair = Curve::Secp256k1.key_pair(path)?;
        validate_secp256k1_public_key(&pair.public)?;

        Ok(pair.into())
    }

    pub fn sign(&self, comm: &mut Comm, message: &[u8]) -> Result<SignOutcome, AppError> {
        let mut info: u32 = 0;
        let mut len: SizeT = DER_MAX_LEN as SizeT;

        let rc = unsafe {
            cx_ecdsa_sign_no_throw(
                &self.origin.private,
                CX_RND_TRNG | CX_LAST,
                CX_NONE,
                message.as_ptr(),
                message.len() as SizeT,
                comm.work_buffer.as_mut_ptr(),
                &mut len as *mut SizeT,
                &mut info as *mut SizeT,
            )
        };

        to_result(rc)?;

        let len = len as usize;
        if len > DER_MAX_LEN {
            return Err(AppError::BadSDKResponse);
        }

        let (r, s) = der_to_r_s(&comm.work_buffer[..len])?;

        let parity = if (info & CX_ECCINFO_PARITY_ODD) != 0 {
            0x01u8
        } else {
            0x00
        };

        comm.append(&[parity]);
        comm.append(&r);
        comm.append(&s);

        self.public(comm);
        comm.append(message);

        Ok(SignOutcome::SignatureSecp256k1)
    }

    pub fn public(&self, comm: &mut Comm) {
        // check if Y is even or odd. Assuming big-endian, just check the last byte.
        let key_parity = if self.origin.public.W[PUB_KEY_UNCOMPRESSED_LAST_BYTE].is_multiple_of(2) {
            PUB_KEY_TYPE_COMPRESSED_Y_EVEN
        } else {
            PUB_KEY_TYPE_COMPRESSED_Y_ODD
        };

        comm.append(&[key_parity]);

        comm.append(&self.origin.public.W[1..1 + PUB_KEY_X_COORDINATE_SIZE]);
    }

    pub fn public_bytes(&self) -> [u8; SECP256K1_PUBLIC_KEY_LEN] {
        let mut pk = [0u8; SECP256K1_PUBLIC_KEY_LEN];

        let key_parity = if self.origin.public.W[PUB_KEY_UNCOMPRESSED_LAST_BYTE].is_multiple_of(2) {
            PUB_KEY_TYPE_COMPRESSED_Y_EVEN
        } else {
            PUB_KEY_TYPE_COMPRESSED_Y_ODD
        };

        pk[0] = key_parity;
        pk[1..].copy_from_slice(&self.origin.public.W[1..1 + PUB_KEY_X_COORDINATE_SIZE]);

        pk
    }
}
