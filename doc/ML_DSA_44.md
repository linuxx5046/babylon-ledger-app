# ML-DSA-44 (post-quantum signatures)

The app can derive ML-DSA-44 (FIPS 204) keys from the device seed and sign transactions with them. The APDU
commands are described in [api.md](api.md): [GetMlDsaChunk](api.md#getmldsachunk) (`0xB0`),
[GetPubKeyMlDsa44](api.md#getpubkeymldsa44) (`0xB1`) and [SignTxMlDsa44](api.md#signtxmldsa44) (`0xB2`).

## Supported devices

| Device      | ML-DSA-44 |
|-------------|-----------|
| Nano S Plus | Yes       |
| Stax        | Yes       |
| Flex        | Yes       |
| Apex P      | Yes       |
| Nano X      | **No**    |

### Why Nano X is excluded

Signing with ML-DSA-44 uses 23 284 bytes of stack. Nano X does not have that much free stack, and reducing its
heap was tested and is not enough. ML-DSA is therefore not built for Nano X:

- All ML-DSA code is under `#[cfg(not(ledger_device = "nanox"))]`.
- The `mldsa` feature of `ledger_device_sdk` is only enabled for the `thumbv8m.main-none-eabi` target in
  `Cargo.toml`, so the SDK ML-DSA code is not linked on Nano X.
- On Nano X the commands `0xB0`-`0xB2` answer `0x6E01` (unknown instruction). The Nano X build is otherwise the
  same as version 0.8.0 (heap 8 KB).

### Heap on Stax and Flex

With the default 8 KB heap, Stax and Flex had only 432 bytes of stack left while signing. The heap is reduced to
4 KB on these two devices (`.cargo/config.toml`, `[env] HEAP_SIZE = "stax: 4096, flex: 4096"`), which leaves
4 528 bytes. Nano S Plus has 5 484 bytes left with its default heap. Apex P keeps its default heap.

The stack figures were measured with the `stack_probe` feature (development only, commands `0xF0`/`0xF1`, never
enabled in release builds).

## Key derivation

ML-DSA keys use CAP-26 paths with a dedicated key kind:

```
m/44'/1022'/<network>'/<entity>'/1552'/<index>'
```

- `<entity>` is `525'` (account) or `618'` (identity), as for the other CAP-26 paths.
- `1552'` is the ML-DSA-44 transaction signing key kind.

The key pair is derived in two steps:

1. ξ (32 bytes) = the SLIP-10 Ed25519 private key of the path.
2. (public key, private key) = `ML-DSA.KeyGen_internal(ξ)` for ML-DSA-44 (FIPS 204, deterministic key generation
   from a seed). The device calls `MLDSA_internal_keygen` of the Ledger C SDK.

The same seed phrase and path always give the same key pair, so the public key can be computed off the device. The
Ragger tests do it with `dilithium-py` 1.5.1 (BIP39 seed → SLIP-10 Ed25519 → `ML_DSA_44.key_derive(ξ)`) and
compare it with the device.

The public key is returned in the FIPS 204 encoding (1312 bytes).

### Provisional key kinds

The ML-DSA key kinds are **provisional** and not (yet) part of CAP-26. Their value is the ASCII sum of the key
kind name, the same convention as the existing CAP-26 key kinds:

| Key kind | Use                                                   |
|----------|-------------------------------------------------------|
| `1552'`  | ML-DSA-44 transaction signing                         |
| `1555'`  | ML-DSA-65 transaction signing (reserved, not built)   |

If CAP-26 assigns different values, the app and the wallets must be updated together.

### Key separation

ξ is an Ed25519 private key. If a command exposed the Ed25519 public key of an ML-DSA path, a quantum attacker
could recover ξ from it, and with ξ the ML-DSA private key. For this reason:

- ML-DSA commands only accept their own key kind (`1552'` for ML-DSA-44). Any other key kind answers `0x6E16`.
- Ed25519 commands do not accept the ML-DSA key kinds (`0x6E16`), and Secp256k1 commands only accept Olympia paths.

Both directions are covered by the Ragger tests.

## Signing

`SignTxMlDsa44` reviews the transaction exactly like `SignTxEd25519` (verbose or summary mode, blind signing
rules, rejection with `0x6E50`). After approval the device signs the 32-byte transaction hash it calculated, which
is the same hash returned by the Ed25519 command:

```
signature = ML-DSA.Sign(private key, message = transaction hash (32 bytes), ctx = empty)
```

- Pure ML-DSA, not HashML-DSA (FIPS 204 pre-hash variant).
- Empty context string. Domain separation is already part of the Radix transaction hash.

A verifier (node, wallet) must use the same rule:

```
ML-DSA.Verify(public key, message = transaction hash (32 bytes), signature, ctx = empty)
```

The signature (2420 bytes) is read with `GetMlDsaChunk` after the last packet of `SignTxMlDsa44`.

## Randomness: deterministic keys, randomized signatures

Key generation and signing use randomness differently, on purpose:

- **Key generation is deterministic by design.** The key pair is `ML-DSA.KeyGen_internal(ξ)`, where ξ is the
  32-byte SLIP-10 Ed25519 private key of the derivation path. The same seed phrase and path must always give the
  same key, otherwise accounts could not be recovered from the seed phrase. The secrecy of the key comes from the
  seed phrase (a 24-word BIP39 seed phrase carries 256 bits of entropy), exactly as for the Ed25519 and Secp256k1
  keys of the app. ξ never leaves the device and is erased after use.
- **Signing is randomized ("hedged" ML-DSA, FIPS 204).** Every signature uses 32 fresh bytes from the device's
  hardware random number generator. The app calls `ledger_device_sdk::mldsa::sign`, which calls the C SDK
  `MLDSA_sign`; that function fills its `rnd` input with `cx_rng_no_throw(rnd, MLDSA_RNDBYTES)` before signing
  (`lib_cxng/src/cx_mldsa.c` in the Ledger C SDK, checked at commit `fea5cb38`, the one in the development image).
  As a consequence, signing the same transaction twice gives two different signatures, both valid. Tests and
  integrators must verify signatures, not compare them byte for byte.

## ML-DSA-65

The code for ML-DSA-65 (commands `0xB5`/`0xB6`, key kind `1555'`) is behind the `mldsa65` Cargo feature. It is
**not built in release builds and has not been tested**. Do not use it.

## Tests

- `ragger_tests/test_mldsa44.py`: public keys and determinism, signatures verified with `dilithium-py`, key
  separation, `GetMlDsaChunk` errors, Nano X answers, rejection in summary mode.
- `ragger_tests/test_mldsa44_verbose.py`: rejection in verbose mode (separate module because verbose mode is a
  persistent setting).
