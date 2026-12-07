#[cfg(not(ledger_device = "nanox"))]
use ledger_device_sdk::mldsa::MlDsaParam;
use crate::crypto::curves::Curve;
use crate::sign::decoding_mode::DecodingMode;
use sbor::digest::hash_calculator::HashCalculatorMode;

#[repr(u8)]
#[derive(PartialEq, Copy, Clone)]
pub enum SignMode {
    TxEd25519Verbose,
    TxEd25519Summary,
    TxSecp256k1Verbose,
    TxSecp256k1Summary,
    AuthEd25519,
    AuthSecp256k1,
    PreAuthHashEd25519,
    PreAuthHashSecp256k1,
    PreAuthRawEd25519,
    PreAuthRawSecp256k1,
    #[cfg(not(ledger_device = "nanox"))]
    TxMlDsa44Verbose,
    #[cfg(not(ledger_device = "nanox"))]
    TxMlDsa44Summary,
    #[cfg(all(feature = "mldsa65", not(ledger_device = "nanox")))]
    TxMlDsa65Verbose,
    #[cfg(all(feature = "mldsa65", not(ledger_device = "nanox")))]
    TxMlDsa65Summary,
}

#[repr(u8)]
#[derive(PartialEq, Copy, Clone)]
pub enum SignType {
    None,
    Verbose,
    Summary,
}

#[repr(u8)]
#[derive(PartialEq, Copy, Clone)]
pub enum ReviewType {
    Transaction,
    OwnershipProof,
    PreAuthHash,
    PreAuthRaw,
}

impl SignMode {
    /// ML-DSA parameter set for ML-DSA sign modes. `curve()` stays Ed25519 for them:
    /// it is the derivation curve (ξ = SLIP-10 ed25519 key of the ML-DSA path) and
    /// the network is read from the CAP-26 path as usual.
    #[cfg(not(ledger_device = "nanox"))]
    pub fn mldsa_param(&self) -> Option<MlDsaParam> {
        match self {
            SignMode::TxMlDsa44Verbose | SignMode::TxMlDsa44Summary => Some(MlDsaParam::MlDsa44),
            #[cfg(feature = "mldsa65")]
            SignMode::TxMlDsa65Verbose | SignMode::TxMlDsa65Summary => Some(MlDsaParam::MlDsa65),
            _ => None,
        }
    }

    pub fn requires_blind_signing(&self) -> bool {
        matches!(
            self,
            SignMode::PreAuthHashEd25519
                | SignMode::PreAuthRawEd25519
                | SignMode::PreAuthHashSecp256k1
                | SignMode::PreAuthRawSecp256k1
        )
    }

    pub fn curve(&self) -> Curve {
        match self {
            SignMode::TxEd25519Verbose
            | SignMode::TxEd25519Summary
            | SignMode::AuthEd25519
            | SignMode::PreAuthHashEd25519
            | SignMode::PreAuthRawEd25519 => Curve::Ed25519,
            SignMode::TxSecp256k1Verbose
            | SignMode::TxSecp256k1Summary
            | SignMode::AuthSecp256k1
            | SignMode::PreAuthHashSecp256k1
            | SignMode::PreAuthRawSecp256k1 => Curve::Secp256k1,
            #[cfg(not(ledger_device = "nanox"))]
            SignMode::TxMlDsa44Verbose | SignMode::TxMlDsa44Summary => Curve::Ed25519,
            #[cfg(all(feature = "mldsa65", not(ledger_device = "nanox")))]
            SignMode::TxMlDsa65Verbose | SignMode::TxMlDsa65Summary => Curve::Ed25519,
        }
    }

    pub fn sign_type(&self) -> SignType {
        match self {
            SignMode::TxEd25519Verbose | SignMode::TxSecp256k1Verbose => SignType::Verbose,
            SignMode::TxEd25519Summary | SignMode::TxSecp256k1Summary => SignType::Summary,
            #[cfg(not(ledger_device = "nanox"))]
            SignMode::TxMlDsa44Verbose => SignType::Verbose,
            #[cfg(not(ledger_device = "nanox"))]
            SignMode::TxMlDsa44Summary => SignType::Summary,
            #[cfg(all(feature = "mldsa65", not(ledger_device = "nanox")))]
            SignMode::TxMlDsa65Verbose => SignType::Verbose,
            #[cfg(all(feature = "mldsa65", not(ledger_device = "nanox")))]
            SignMode::TxMlDsa65Summary => SignType::Summary,
            _ => SignType::None,
        }
    }

    pub fn review_type(&self) -> ReviewType {
        match self {
            SignMode::TxEd25519Verbose
            | SignMode::TxSecp256k1Verbose
            | SignMode::TxEd25519Summary
            | SignMode::TxSecp256k1Summary => ReviewType::Transaction,
            SignMode::AuthEd25519 | SignMode::AuthSecp256k1 => ReviewType::OwnershipProof,
            SignMode::PreAuthHashEd25519 | SignMode::PreAuthHashSecp256k1 => {
                ReviewType::PreAuthHash
            }
            SignMode::PreAuthRawEd25519 | SignMode::PreAuthRawSecp256k1 => ReviewType::PreAuthRaw,
            #[cfg(not(ledger_device = "nanox"))]
            SignMode::TxMlDsa44Verbose | SignMode::TxMlDsa44Summary => ReviewType::Transaction,
            #[cfg(all(feature = "mldsa65", not(ledger_device = "nanox")))]
            SignMode::TxMlDsa65Verbose | SignMode::TxMlDsa65Summary => ReviewType::Transaction,
        }
    }

    pub fn shows_instructions(&self) -> bool {
        match self {
            SignMode::TxSecp256k1Summary
            | SignMode::TxEd25519Summary
            | SignMode::AuthEd25519
            | SignMode::AuthSecp256k1
            | SignMode::PreAuthHashEd25519
            | SignMode::PreAuthHashSecp256k1
            | SignMode::PreAuthRawEd25519
            | SignMode::PreAuthRawSecp256k1 => false,
            SignMode::TxSecp256k1Verbose | SignMode::TxEd25519Verbose => true,
            #[cfg(not(ledger_device = "nanox"))]
            SignMode::TxMlDsa44Verbose => true,
            #[cfg(not(ledger_device = "nanox"))]
            SignMode::TxMlDsa44Summary => false,
            #[cfg(all(feature = "mldsa65", not(ledger_device = "nanox")))]
            SignMode::TxMlDsa65Verbose => true,
            #[cfg(all(feature = "mldsa65", not(ledger_device = "nanox")))]
            SignMode::TxMlDsa65Summary => false,
        }
    }

    pub fn hash_mode(&self) -> HashCalculatorMode {
        match self {
            SignMode::PreAuthHashEd25519
            | SignMode::PreAuthHashSecp256k1
            | SignMode::PreAuthRawEd25519
            | SignMode::PreAuthRawSecp256k1 => HashCalculatorMode::PreAuth,
            _ => HashCalculatorMode::Transaction,
        }
    }

    pub fn decoding_mode(&self) -> DecodingMode {
        match self {
            SignMode::AuthEd25519 | SignMode::AuthSecp256k1 => DecodingMode::Auth,
            SignMode::PreAuthHashEd25519 | SignMode::PreAuthHashSecp256k1 => DecodingMode::PreAuth,
            SignMode::TxEd25519Verbose
            | SignMode::TxSecp256k1Verbose
            | SignMode::TxEd25519Summary
            | SignMode::TxSecp256k1Summary
            | SignMode::PreAuthRawEd25519
            | SignMode::PreAuthRawSecp256k1 => DecodingMode::Transaction,
            #[cfg(not(ledger_device = "nanox"))]
            SignMode::TxMlDsa44Verbose | SignMode::TxMlDsa44Summary => DecodingMode::Transaction,
            #[cfg(all(feature = "mldsa65", not(ledger_device = "nanox")))]
            SignMode::TxMlDsa65Verbose | SignMode::TxMlDsa65Summary => DecodingMode::Transaction,
        }
    }
}
