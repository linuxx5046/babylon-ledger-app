# Changelog

All notable changes to this project are documented in this file.

## [0.9.0]

### Added
- ML-DSA-44 (FIPS 204, post-quantum) on Nano S Plus, Stax, Flex and Apex P. See
  [doc/ML_DSA_44.md](doc/ML_DSA_44.md).
  - `GetPubKeyMlDsa44` (INS `0xB1`): answers the public key length; the key (1312 bytes) is read with
    `GetMlDsaChunk`.
  - `SignTxMlDsa44` (INS `0xB2`): same review as `SignTxEd25519`; the last packet answers the signature length and
    the transaction hash; the signature (2420 bytes) is read with `GetMlDsaChunk`.
  - `GetMlDsaChunk` (INS `0xB0`): reads the pending ML-DSA output in chunks of 250 bytes (P1 = chunk index). Any
    other command clears the output.
  - New status word `0x6E80`: `GetMlDsaChunk` without a pending output.
  - Keys use the provisional CAP-26 key kind `1552'` (not yet in CAP-26). The key pair is derived
    deterministically from the SLIP-10 Ed25519 private key of the path (FIPS 204 `ML-DSA.KeyGen_internal`).
  - Signatures are pure ML-DSA over the 32-byte transaction hash with an empty context.
  - ML-DSA paths are only accepted by the ML-DSA commands, and the ML-DSA commands only accept their own key kind
    (`0x6E16`).
- Ragger tests for ML-DSA-44 (`test_mldsa44.py`, `test_mldsa44_verbose.py`), signatures verified with
  `dilithium-py`.

### Changed
- Heap reduced from 8 KB to 4 KB on Stax and Flex, to leave enough stack for ML-DSA-44 signing.

### Not included
- Nano X: ML-DSA is not built (signing needs 23 284 bytes of stack, which Nano X does not have). The ML-DSA
  commands answer `0x6E01` and the Nano X build is unchanged.
- ML-DSA-65: code behind the `mldsa65` Cargo feature, not built in releases and not tested.

### Fixed
- Derivation paths with more than 8 elements made the app panic and exit (`Bip32Path::read` copied the elements
  into an 8-element array without checking the count sent by the host). The app now answers `0x6E10`
  (BadBip32PathLen) and keeps running. Present since the first versions of the app; not exploitable beyond closing
  the app. Test: `ragger_tests/test_bip32_path_len.py`.
- Secp256k1 signatures: about 1 signature in 170 was invalid. The conversion of the SDK DER signature to
  r||s assumed r and s were 32 bytes (or 33 for r); with random k they can be shorter (leading zero bytes
  are not encoded in DER), and the app then returned a wrong r or s (for a short s, also 1-2 bytes read
  past the DER in the work buffer). The DER signature is now fully parsed and r and s are left-padded to
  32 bytes. Affects every Secp256k1 signing command (`0x51`, `0x71`, `0xA2`, `0xA4`); present since the
  first versions of the app. The response format is unchanged.
  `ragger_tests/tools/der_parse_check.py` applies the old and the new conversion to random signatures off
  the device and counts the invalid ones (`--fixed` for the new one). `ragger_tests/stress_secp256k1.py`
  signs many times on Speculos and verifies every signature (run explicitly, not part of the normal run).
- `cargo ledger clippy <device> -- -- -Dwarnings` failed on Nano X (`dead_code` on the ML-DSA-65 key kind)
  and on the other devices (`deref_addrof` in the ML-DSA output buffer).
- `doc/api.md`: `GetAppSettings` is INS `0x22` (was `0x20`); intermediate chunks use class `0xAB` (was `0xAD`);
  `GetDeviceId` returns 32 bytes; device model codes `03`-`05`; `SignTxSecp256k1` data INS is `0x51`;
  Secp256k1 responses: 65-byte signature (parity, r, s), digest at bytes 98-129; derivation path element offsets;
  address rejection (`0x6E04`).

## [0.8.0]

### Added
- On-device subintent hash calculation: new commands `SignPreAuthRawEd25519` (INS `0xA3`) and
  `SignPreAuthRawSecp256k1` (INS `0xA4`). The wallet sends the whole subintent, the device decodes it,
  calculates the hash itself and signs it (the existing `0xA1`/`0xA2` commands sign a hash computed by
  the host).
- Support for Ledger Stax, Ledger Flex and Ledger Apex P (Nano Gen5).
- `GetDeviceModel` codes for the new devices: `03` Flex, `04` Stax, `05` Apex P
  (`01` Nano S Plus and `02` Nano X unchanged, `00` reserved for Nano S).
- Address verification can now be rejected on the device: the app answers `0x6E04` (UserCancelled)
  and returns no address. Before, the address was always returned.
- When a request needs blind signing and blind signing is disabled, the device explains it and offers
  "Go to settings" (opens the app settings) or "Reject transaction".
- Status screens at the end of every review (signed / rejected / address verified).

### Changed
- Pre-authorizations (hash and raw) with blind signing disabled are rejected with the first packet
  with `0x6E38` (before: `0x6E72` after the last packet). Non-decodable transactions in summary mode
  still answer `0x6E38` after the last packet.
- User interface rewritten with NBGL on every device (`nano_nbgl` on Nano S Plus and Nano X):
  home, settings, address verification, ownership proof (ROLA), pre-authorization hash and
  transaction review.
- Transactions are reviewed in streaming mode; rejecting in the middle of a review stops the
  signing (`0x6E50`, as before).
- Pre-authorization and blind transaction reviews start with Ledger's blind signing warning.
- Settings stored with the SDK NVM settings (one byte per setting). Default values unchanged
  (verbose mode and blind signing off). Settings are reset when the app is updated.
- `ledger_device_sdk` 1.47.1, built on the built-in Rust targets, toolchain pinned to
  `nightly-2026-09-15`.
- Final app icons for every device, generated with Ledger's icon tools from the official Radix logo.
- Ragger tests rewritten for NBGL on the five devices, with new golden snapshots.

### Removed
- Nano S support.
- BAGL user interface.

### Fixed
- Compiler warnings and Clippy lints (`cargo ledger clippy <device> -- -- -Dwarnings` is clean on
  every device).
