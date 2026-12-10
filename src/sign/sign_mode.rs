#[cfg(not(ledger_device = "nanox"))]
use ledger_device_sdk::mldsa::MlDsaParam;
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

/// Key scheme of a sign mode (see `SignMode::key_scheme`).
#[derive(PartialEq, Copy, Clone)]
pub enum KeyScheme {
    Ed25519,
    Secp256k1,
    #[cfg(not(ledger_device = "nanox"))]
    MlDsa(MlDsaParam),
}

/// Where the network shown during a review comes from (see `SignMode::network_source`).
#[derive(PartialEq, Copy, Clone)]
pub enum NetworkSource {
    /// Network id element of the CAP-26 path.
    Cap26Path,
    /// Olympia paths carry no network: always Olympia mainnet.
    OlympiaMainnet,
}

impl SignMode {
    /// Which key the sign mode derives and signs with.
    ///
    /// ML-DSA is its own case, so every `match` that derives or signs has to handle it explicitly:
    /// an ML-DSA path must never be used to derive an Ed25519 or Secp256k1 key (the SLIP-10 Ed25519
    /// private key of an ML-DSA path is the ML-DSA keygen seed ξ).
    pub fn key_scheme(&self) -> KeyScheme {
        match self {
            SignMode::TxEd25519Verbose
            | SignMode::TxEd25519Summary
            | SignMode::AuthEd25519
            | SignMode::PreAuthHashEd25519
            | SignMode::PreAuthRawEd25519 => KeyScheme::Ed25519,
            SignMode::TxSecp256k1Verbose
            | SignMode::TxSecp256k1Summary
            | SignMode::AuthSecp256k1
            | SignMode::PreAuthHashSecp256k1
            | SignMode::PreAuthRawSecp256k1 => KeyScheme::Secp256k1,
            #[cfg(not(ledger_device = "nanox"))]
            SignMode::TxMlDsa44Verbose | SignMode::TxMlDsa44Summary => {
                KeyScheme::MlDsa(MlDsaParam::MlDsa44)
            }
            #[cfg(all(feature = "mldsa65", not(ledger_device = "nanox")))]
            SignMode::TxMlDsa65Verbose | SignMode::TxMlDsa65Summary => {
                KeyScheme::MlDsa(MlDsaParam::MlDsa65)
            }
        }
    }

    /// Where the network shown to the user comes from. Says nothing about which key is used.
    pub fn network_source(&self) -> NetworkSource {
        match self.key_scheme() {
            KeyScheme::Secp256k1 => NetworkSource::OlympiaMainnet,
            KeyScheme::Ed25519 => NetworkSource::Cap26Path,
            #[cfg(not(ledger_device = "nanox"))]
            KeyScheme::MlDsa(_) => NetworkSource::Cap26Path,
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
