use ledger_device_sdk::mldsa::{MlDsaParam, MLDSA44_SK_LEN};
#[cfg(feature = "mldsa65")]
use ledger_device_sdk::mldsa::MLDSA65_SK_LEN;

use crate::app_error::AppError;
use crate::crypto::bip32::Bip32Path;
use crate::crypto::mldsa::{derive_key_pair, MlDsaSecretKey};
use crate::handler::mldsa_out;
use crate::io::Comm;

// The public key is written straight into the static output buffer (no stack copy);
// the secret key lives on the stack and is zeroized on drop.
fn derive_public_key<const SK: usize>(path: &Bip32Path, param: MlDsaParam) -> Result<usize, AppError> {
    let mut sk = MlDsaSecretKey([0u8; SK]);
    let pk_len = param.pk_len();
    let pk = &mut mldsa_out::buffer()[..pk_len];

    derive_key_pair(path, param, pk, &mut sk.0)?;
    Ok(pk_len)
}

pub fn handle_44(comm: &mut Comm) -> Result<(), AppError> {
    let path = Bip32Path::read_cap26_mldsa(comm, MlDsaParam::MlDsa44)?;
    let len = derive_public_key::<MLDSA44_SK_LEN>(&path, MlDsaParam::MlDsa44)?;
    mldsa_out::commit(comm, len);
    Ok(())
}

#[cfg(feature = "mldsa65")]
pub fn handle_65(comm: &mut Comm) -> Result<(), AppError> {
    let path = Bip32Path::read_cap26_mldsa(comm, MlDsaParam::MlDsa65)?;
    let len = derive_public_key::<MLDSA65_SK_LEN>(&path, MlDsaParam::MlDsa65)?;
    mldsa_out::commit(comm, len);
    Ok(())
}
