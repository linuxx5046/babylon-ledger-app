#[derive(Copy, Clone)]
#[repr(u8)]
pub enum SignOutcome {
    SendNextPacket,
    SigningRejected,
    SignatureEd25519,
    SignatureSecp256k1,
    #[cfg(not(ledger_device = "nanox"))]
    SignatureMlDsa,
}
