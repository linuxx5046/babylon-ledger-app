# Babylon Ledger App API

All communication is performed using APDU protocol ([see APDU description](apdu.md)) via USB.

## Overview

| API Name                                              | Instruction Code | Description                                                                                                                                                                                                                                                           |
|-------------------------------------------------------|------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| [GetAppVersion](#getappversion)                       | 0x10             | Get application version as 3 bytes, where each byte represents version component: __Major__, __Minor__ and __Patch Level__.                                                                                                                                           |
| [GetDeviceModel](#getdevicemodel)                     | 0x11             | Get device model code byte (see [GetDeviceModel](#getdevicemodel) for the codes).                                                                                                                                                                                     |
| [GetDeviceId](#getdeviceid)                           | 0x12             | Get device ID byte array (32 bytes)                                                                                                                                                                                                                                   |
| [GetAppSettings](#getappsettings)                     | 0x22             | Get application settings                                                                                                                                                                                                                                              |
| [GetPubKeyEd25519](#getpubkeyed25519)                 | 0x21             | Get Ed25519 public key for provided derivation path. Derivation path must conform to CAP-26 SLIP 10 HD Derivation Path Scheme.                                                                                                                                        |
| [GetPubKeySecp256k1](#getpubkeysecp256k1)             | 0x31             | Get Secp256k1 public key for provided derivation path.                                                                                                                                                                                                                |
| [SignTxEd25519](#signtxed25519)                       | 0x41             | Sign transaction intent using Ed25519 curve and given derivation path. Derivation path must conform to CAP-26 SLIP 10 HD Derivation Path Scheme. In verbose mode every instruction of the transaction intent is decoded and displayed to the user; otherwise a summary is displayed. |
| [SignTxSecp256k1](#signtxsecp256k1)                   | 0x51             | Sign transaction intent using Secp256k1 curve and given derivation path. In verbose mode every instruction of the transaction intent is decoded and displayed to the user; otherwise a summary is displayed.                                                         |
| [SignAuthEd25519](#signauthed25519)                   | 0x61             | Sign provided 32 bytes digest using Ed25519 curve and given derivation path. Derivation path must conform to CAP-26 SLIP 10 HD Derivation Path Scheme.                                                                                                                |
| [SignAuthSecp256k1](#signauthsecp256k1)               | 0x71             | Sign provided 32 bytes digest using Secp256k1 curve and given derivation path.                                                                                                                                                                                        |
| [VerifyAddressEd25519](#verifyaddressed25519)         | 0x81             | Verify Bech32m address for a given derivation path for Ed25519 curve.                                                                                                                                                                                                 |
| [VerifyAddressSecp256k1](#verifyaddresssecp256k1)     | 0x91             | Verify Bech32m address for a given derivation path for Secp256k1 curve.                                                                                                                                                                                               |
| [SignPreAuthHashEd25519](#signpreauthhashed25519)     | 0xA1             | Sign provided pre-auth hash using Ed25519 curve and given derivation path. Derivation path must conform to CAP-26 SLIP 10 HD Derivation Path Scheme.                                                                                                                  |
| [SignPreAuthHashSecp256k1](#signpreauthhashsecp256k1) | 0xA2             | Sign provided pre-auth hash using Secp256k1 curve and given derivation path.                                                                                                                                                                                          |
| [SignPreAuthRawEd25519](#signpreauthrawed25519)       | 0xA3             | Sign raw pre-auth by calculating hash and using Ed25519 curve and given derivation path. Derivation path must conform to CAP-26 SLIP 10 HD Derivation Path Scheme.                                                                                                    |
| [SignPreAuthRawSecp256k1](#signpreauthrawsecp256k1)   | 0xA4             | Sign raw pre-auth by calculating hash and using Secp256k1 curve and given derivation path.                                                                                                                                                                            |
| [GetMlDsaChunk](#getmldsachunk)                       | 0xB0             | Read the pending ML-DSA output (public key or signature) in chunks of 250 bytes. Not available on Nano X.                                                                                                                                                             |
| [GetPubKeyMlDsa44](#getpubkeymldsa44)                 | 0xB1             | Get ML-DSA-44 public key for provided derivation path (ML-DSA-44 key kind only). Not available on Nano X.                                                                                                                                                             |
| [SignTxMlDsa44](#signtxmldsa44)                       | 0xB2             | Sign transaction intent using ML-DSA-44 and given derivation path (ML-DSA-44 key kind only). Same review as SignTxEd25519. Not available on Nano X.                                                                                                                   |

ML-DSA-44 is described in [ML_DSA_44.md](ML_DSA_44.md). On Nano X the ML-DSA commands are not compiled and answer
`0x6E01` (unknown instruction).

## Derivation path format

All commands that take a derivation path use the same encoding:

| Data       | Description                                       |
|------------|---------------------------------------------------|
| byte 0     | Number of elements in derivation path             |
| bytes 1-4  | First element of derivation path, big endian      |
| bytes 5-8  | Second element of derivation path, big endian     |
| ...        | Remaining elements, 4 bytes each, big endian      |

## Transaction data chunks

Commands that receive a transaction or pre-auth intent split it into chunks of up to 255 bytes. The derivation
path is sent first with class byte `0xAA`. Then the data chunks follow: intermediate chunks with class byte `0xAB`,
the last chunk with class byte `0xAC`.

## GetAppVersion

Get application version.

APDU:

| CLA  | INS  | P1   | P2   | Data |
|------|------|------|------|------|
| 0xAA | 0x10 | 0x00 | 0x00 | None |

Response (3 bytes):

| Data   | Description               |
|--------|---------------------------|
| byte 0 | Major application version |
| byte 1 | Minor application version |
| byte 2 | Patch level               |

## GetDeviceModel

Get device model information.

APDU:

| CLA  | INS  | P1   | P2   | Data |
|------|------|------|------|------|
| 0xAA | 0x11 | 0x00 | 0x00 | None |

Response (1 byte):

| Data   | Description                                                                                                                         |
|--------|-------------------------------------------------------------------------------------------------------------------------------------|
| byte 0 | Device model code byte:<br>0 - Nano S (reserved, no longer built)<br>1 - Nano S Plus<br>2 - Nano X<br>3 - Flex<br>4 - Stax<br>5 - Apex P |

## GetDeviceId

Get ID of the device. The ID is the Blake2b-256 hash of the Ed25519 public key of the derivation path
`m/44'/1022'/365'`. Two devices with the same seed phrase have the same device ID.

APDU:

| CLA  | INS  | P1   | P2   | Data |
|------|------|------|------|------|
| 0xAA | 0x12 | 0x00 | 0x00 | None |

Response (32 bytes):

| Data      | Description          |
|-----------|----------------------|
| byte 0-31 | Device ID byte array |

## GetAppSettings

Get application settings.

APDU:

| CLA  | INS  | P1   | P2   | Data |
|------|------|------|------|------|
| 0xAA | 0x22 | 0x00 | 0x00 | None |

Response (2 bytes):

| Data   | Description                                                                          |
|--------|--------------------------------------------------------------------------------------|
| byte 0 | Verbose mode state<br>0 - Verbose mode disabled<br>1 - Verbose mode enabled          |
| byte 1 | "Blind signing" state<br>0 - "Blind signing" disabled<br>1 - "Blind signing" enabled |

## GetPubKeyEd25519

Get Ed25519 public key for provided derivation path. Derivation path should follow the format described in CAP-26 SLIP
10 HD Derivation Path Scheme.

APDU:

| CLA  | INS  | P1   | P2   | Data                                                         |
|------|------|------|------|--------------------------------------------------------------|
| 0xAA | 0x21 | 0x00 | 0x00 | Derivation path (see [format](#derivation-path-format))      |

Response (32 bytes):

| Data      | Description        |
|-----------|--------------------|
| byte 0-31 | Ed25519 public key |

## GetPubKeySecp256k1

Get Secp256k1 public key for provided derivation path.

APDU:

| CLA  | INS  | P1   | P2   | Data                                                         |
|------|------|------|------|--------------------------------------------------------------|
| 0xAA | 0x31 | 0x00 | 0x00 | Derivation path (see [format](#derivation-path-format))      |

Response (33 bytes):

| Data      | Description          |
|-----------|----------------------|
| byte 0-32 | Secp256k1 public key |

Returned key is a compressed key. First byte is always 0x02 or 0x03, depending on the parity of the y-coordinate.
The remaining 32 bytes are the x-coordinate.

## Secp256k1 signature format

All Secp256k1 signing commands return the signature in a fixed 65-byte format (not DER):

| Data      | Description                                        |
|-----------|----------------------------------------------------|
| byte 0    | Parity of the y-coordinate of R (`0x00` or `0x01`) |
| byte 1-32 | r                                                  |
| byte 33-64| s                                                  |

## SignTxEd25519

Sign transaction intent using Ed25519 private key and derivation path. Derivation path should follow the format
described in CAP-26 SLIP 10 HD Derivation Path Scheme.

This command decodes transaction intent, retrieves instructions with their parameters and shows them to the user. Since
decoded instruction and parameters may exceed available device resources, the information shown to user might be
incomplete.

This command is invoked in two steps:

- Send derivation path.
- Send transaction intent data (see [chunks](#transaction-data-chunks)). This command can be sent one or more times,
  depending on the size of the transaction intent.

APDU for derivation path:

| CLA  | INS  | P1   | P2   | Data                                                         |
|------|------|------|------|--------------------------------------------------------------|
| 0xAA | 0x41 | 0x00 | 0x00 | Derivation path (see [format](#derivation-path-format))      |

APDU for transaction intent data:

| CLA                                                     | INS  | P1   | P2   | Data                          |
|---------------------------------------------------------|------|------|------|-------------------------------|
| 0xAB - for intermediate chunks<br>0xAC - for last chunk | 0x41 | 0x00 | 0x00 | Transaction intent data chunk |

Upon successful sign, the device returns the signature for the transaction intent. The signature is returned in the
following format:

| Data        | Description        |
|-------------|--------------------|
| byte 0-63   | Ed25519 signature  |
| byte 64-95  | Ed25519 public key |
| byte 96-127 | Calculated digest  |

If user rejects the sign request, then the device returns error code 0x6e50 (User rejected the sign request).

## SignTxSecp256k1

Sign transaction intent using Secp256k1 private key and derivation path.

This command decodes transaction intent, retrieves instructions with their parameters and shows them to the user. Since
decoded instruction and parameters may exceed available device resources, the information shown to user might be
incomplete.

This command is invoked in two steps:

- Send derivation path.
- Send transaction intent data (see [chunks](#transaction-data-chunks)). This command can be sent one or more times,
  depending on the size of the transaction intent.

APDU for derivation path:

| CLA  | INS  | P1   | P2   | Data                                                         |
|------|------|------|------|--------------------------------------------------------------|
| 0xAA | 0x51 | 0x00 | 0x00 | Derivation path (see [format](#derivation-path-format))      |

APDU for transaction intent data:

| CLA                                                     | INS  | P1   | P2   | Data                          |
|---------------------------------------------------------|------|------|------|-------------------------------|
| 0xAB - for intermediate chunks<br>0xAC - for last chunk | 0x51 | 0x00 | 0x00 | Transaction intent data chunk |

Upon successful sign, the device returns the signature for the transaction intent. The signature is returned in the
following format:

| Data        | Description                                                         |
|-------------|---------------------------------------------------------------------|
| byte 0-64   | Secp256k1 signature (see [format](#secp256k1-signature-format))     |
| byte 65-97  | Secp256k1 public key (compressed)                                   |
| byte 98-129 | Calculated digest                                                   |

If user rejects the sign request, then the device returns error code 0x6e50 (User rejected the sign request).

## SignAuthEd25519

Sign auth request data using Ed25519 private key and derivation path. Derivation path should follow the format described
in CAP-26 SLIP 10 HD Derivation Path Scheme.

This command is invoked in two steps:

- Send derivation path.
- Send auth request data (nonce, origin and dApp address). This packet uses class byte set to `0xAC`.

APDU for derivation path:

| CLA  | INS  | P1   | P2   | Data                                                         |
|------|------|------|------|--------------------------------------------------------------|
| 0xAA | 0x61 | 0x00 | 0x00 | Derivation path (see [format](#derivation-path-format))      |

APDU for auth request data:

| CLA  | INS  | P1   | P2   | Data                                                                                                                                                                                       |
|------|------|------|------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| 0xAC | 0x61 | 0x00 | 0x00 | Auth request data in the following format:<br>byte 0-31 - nonce<br>byte 32 - dApp address length<br>byte 33-... - dApp address<br>byte ... - bytes left after dApp address contains origin |

Upon successful sign, the device returns the signature for the given auth request. The signature is returned in the
following format:

| Data        | Description        |
|-------------|--------------------|
| byte 0-63   | Ed25519 signature  |
| byte 64-95  | Ed25519 public key |
| byte 96-127 | Calculated digest  |

If user rejects the sign request, then the device returns error code 0x6e50 (User rejected the sign request).

## SignAuthSecp256k1

Sign auth request data using Secp256k1 private key and derivation path.

This command is invoked in two steps:

- Send derivation path.
- Send auth request data (nonce, origin and dApp address). This packet uses class byte set to `0xAC`.

APDU for derivation path:

| CLA  | INS  | P1   | P2   | Data                                                         |
|------|------|------|------|--------------------------------------------------------------|
| 0xAA | 0x71 | 0x00 | 0x00 | Derivation path (see [format](#derivation-path-format))      |

APDU for auth request data:

| CLA  | INS  | P1   | P2   | Data                                                                                                                                                                                       |
|------|------|------|------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| 0xAC | 0x71 | 0x00 | 0x00 | Auth request data in the following format:<br>byte 0-31 - nonce<br>byte 32 - dApp address length<br>byte 33-... - dApp address<br>byte ... - bytes left after dApp address contains origin |

Upon successful sign, the device returns the signature for the given auth request. The signature is returned in the
following format:

| Data        | Description                                                         |
|-------------|---------------------------------------------------------------------|
| byte 0-64   | Secp256k1 signature (see [format](#secp256k1-signature-format))     |
| byte 65-97  | Secp256k1 public key (compressed)                                   |
| byte 98-129 | Calculated digest                                                   |

If user rejects the sign request, then the device returns error code 0x6e50 (User rejected the sign request).

## VerifyAddressEd25519

Verify bech32m address for a given derivation path using Ed25519 curve.

APDU:

| CLA  | INS  | P1   | P2   | Data                                                         |
|------|------|------|------|--------------------------------------------------------------|
| 0xAA | 0x81 | 0x00 | 0x00 | Derivation path (see [format](#derivation-path-format))      |

Response:

| Data       | Description                              |
|------------|------------------------------------------|
| byte 0-... | bech32m address calculated by the device |

If user rejects the address, then the device returns error code 0x6e04 (User cancelled) and no address.

## VerifyAddressSecp256k1

Verify bech32m address for a given derivation path using Secp256k1 curve.

APDU:

| CLA  | INS  | P1   | P2   | Data                                                         |
|------|------|------|------|--------------------------------------------------------------|
| 0xAA | 0x91 | 0x00 | 0x00 | Derivation path (see [format](#derivation-path-format))      |

Response:

| Data       | Description                              |
|------------|------------------------------------------|
| byte 0-... | bech32m address calculated by the device |

If user rejects the address, then the device returns error code 0x6e04 (User cancelled) and no address.

## SignPreAuthHashEd25519

Sign pre-authorized hash using Ed25519 private key and derivation path. Derivation path should follow the format described
in CAP-26 SLIP 10 HD Derivation Path Scheme.

This command is invoked in two steps:

- Send derivation path.
- Send pre-auth hash. This packet uses class byte set to `0xAC`.

APDU for derivation path:

| CLA  | INS  | P1   | P2   | Data                                                         |
|------|------|------|------|--------------------------------------------------------------|
| 0xAA | 0xA1 | 0x00 | 0x00 | Derivation path (see [format](#derivation-path-format))      |

APDU for pre-auth hash:

| CLA  | INS  | P1   | P2   | Data                     |
|------|------|------|------|--------------------------|
| 0xAC | 0xA1 | 0x00 | 0x00 | 32 bytes of blake2b hash |

Upon successful sign, the device returns the signature for the given pre-authorized hash. The signature is returned in the following format:

| Data        | Description        |
|-------------|--------------------|
| byte 0-63   | Ed25519 signature  |
| byte 64-95  | Ed25519 public key |
| byte 96-127 | Calculated digest  |

If user rejects the sign request, then the device returns error code 0x6e50 (User rejected the sign request).

## SignPreAuthHashSecp256k1

Sign pre-authorized hash using Secp256k1 private key and derivation path.

This command is invoked in two steps:

- Send derivation path.
- Send pre-auth hash. This packet uses class byte set to `0xAC`.

APDU for derivation path:

| CLA  | INS  | P1   | P2   | Data                                                         |
|------|------|------|------|--------------------------------------------------------------|
| 0xAA | 0xA2 | 0x00 | 0x00 | Derivation path (see [format](#derivation-path-format))      |

APDU for pre-auth hash:

| CLA  | INS  | P1   | P2   | Data                     |
|------|------|------|------|--------------------------|
| 0xAC | 0xA2 | 0x00 | 0x00 | 32 bytes of blake2b hash |

Upon successful sign, the device returns the signature for the given pre-authorized hash. The signature is returned in the following format:

| Data        | Description                                                         |
|-------------|---------------------------------------------------------------------|
| byte 0-64   | Secp256k1 signature (see [format](#secp256k1-signature-format))     |
| byte 65-97  | Secp256k1 public key (compressed)                                   |
| byte 98-129 | Calculated digest                                                   |

If user rejects the sign request, then the device returns error code 0x6e50 (User rejected the sign request).

## SignPreAuthRawEd25519

Sign raw pre-authenticated intent using Ed25519 private key and derivation path. Derivation path should follow the format
described in CAP-26 SLIP 10 HD Derivation Path Scheme.

This command decodes intent and calculates the hash using the same hash calculation algorithm as is used by network nodes.
This makes entire signing process much safer as calculated hash is independently verified by device.

This command is invoked in two steps:

- Send derivation path.
- Send pre-auth intent data (see [chunks](#transaction-data-chunks)). This command can be sent one or more times,
  depending on the size of the intent.

APDU for derivation path:

| CLA  | INS  | P1   | P2   | Data                                                         |
|------|------|------|------|--------------------------------------------------------------|
| 0xAA | 0xA3 | 0x00 | 0x00 | Derivation path (see [format](#derivation-path-format))      |

APDU for pre-auth intent data:

| CLA                                                     | INS  | P1   | P2   | Data                       |
|---------------------------------------------------------|------|------|------|----------------------------|
| 0xAB - for intermediate chunks<br>0xAC - for last chunk | 0xA3 | 0x00 | 0x00 | Pre-auth intent data chunk |

Upon successful sign, the device returns the signature for the intent. The signature is returned in the
following format:

| Data        | Description        |
|-------------|--------------------|
| byte 0-63   | Ed25519 signature  |
| byte 64-95  | Ed25519 public key |
| byte 96-127 | Calculated digest  |

If user rejects the sign request, then the device returns error code 0x6e50 (User rejected the sign request).

## SignPreAuthRawSecp256k1

Sign raw pre-authenticated intent using Secp256k1 private key and derivation path.

This command decodes intent and calculates the hash using the same hash calculation algorithm as is used by network nodes.
This makes entire signing process much safer as calculated hash is independently verified by device.

This command is invoked in two steps:

- Send derivation path.
- Send pre-auth intent data (see [chunks](#transaction-data-chunks)). This command can be sent one or more times,
  depending on the size of the intent.

APDU for derivation path:

| CLA  | INS  | P1   | P2   | Data                                                         |
|------|------|------|------|--------------------------------------------------------------|
| 0xAA | 0xA4 | 0x00 | 0x00 | Derivation path (see [format](#derivation-path-format))      |

APDU for pre-auth intent data:

| CLA                                                     | INS  | P1   | P2   | Data                       |
|---------------------------------------------------------|------|------|------|----------------------------|
| 0xAB - for intermediate chunks<br>0xAC - for last chunk | 0xA4 | 0x00 | 0x00 | Pre-auth intent data chunk |

Upon successful sign, the device returns the signature for the intent. The signature is returned in the
following format:

| Data        | Description                                                         |
|-------------|---------------------------------------------------------------------|
| byte 0-64   | Secp256k1 signature (see [format](#secp256k1-signature-format))     |
| byte 65-97  | Secp256k1 public key (compressed)                                   |
| byte 98-129 | Calculated digest                                                   |

If user rejects the sign request, then the device returns error code 0x6e50 (User rejected the sign request).

## ML-DSA output buffer

An ML-DSA public key (1312 bytes) or signature (2420 bytes) does not fit in one APDU response. The command that
produces it (GetPubKeyMlDsa44 or the last packet of SignTxMlDsa44) stores it in an output buffer on the device and
answers with its length. The host then reads it with [GetMlDsaChunk](#getmldsachunk).

The buffer holds only public data. Any command other than GetMlDsaChunk clears it, so the output must be read
before sending another command.

| Output                | Length (bytes)  | Chunks | Last chunk (bytes) |
|-----------------------|-----------------|--------|--------------------|
| ML-DSA-44 public key  | 1312 (`0x0520`) | 0-5    | 62                 |
| ML-DSA-44 signature   | 2420 (`0x0974`) | 0-9    | 170                |

## GetMlDsaChunk

Read one chunk of the pending ML-DSA output. Not available on Nano X.

APDU:

| CLA  | INS  | P1          | P2   | Data |
|------|------|-------------|------|------|
| 0xAA | 0xB0 | Chunk index | 0x00 | None |

Response: bytes `P1 * 250` to `min(P1 * 250 + 250, length) - 1` of the output (250 bytes, fewer for the last chunk).

Errors:

| Status word | Description                                                         |
|-------------|---------------------------------------------------------------------|
| `0x6E80`    | No pending ML-DSA output (never produced, or cleared by a command) |
| `0x6E02`    | Chunk index out of range (`P1 * 250 >= length`)                     |

## GetPubKeyMlDsa44

Get ML-DSA-44 public key for provided derivation path. Not available on Nano X.

The path must be a CAP-26 path with the ML-DSA-44 key kind `1552'`:
`m/44'/1022'/<network>'/<entity>'/1552'/<index>'` (entity `525'` account or `618'` identity). Any other key kind is
rejected with `0x6E16`. The Ed25519 and Secp256k1 commands never accept the key kind `1552'` (see
[ML_DSA_44.md](ML_DSA_44.md)).

APDU:

| CLA  | INS  | P1   | P2   | Data                                                         |
|------|------|------|------|--------------------------------------------------------------|
| 0xAA | 0xB1 | 0x00 | 0x00 | Derivation path (see [format](#derivation-path-format))      |

Response (2 bytes):

| Data     | Description                                         |
|----------|-----------------------------------------------------|
| byte 0-1 | Public key length, big endian (`0x0520` = 1312)     |

The public key (FIPS 204 encoding) is then read with [GetMlDsaChunk](#getmldsachunk), chunks 0-5.

## SignTxMlDsa44

Sign transaction intent using ML-DSA-44 and derivation path. Not available on Nano X.

The path rules are the same as for [GetPubKeyMlDsa44](#getpubkeymldsa44). The review on the device is the same as
for [SignTxEd25519](#signtxed25519) (verbose or summary mode, blind signing rules). The device signs the 32-byte
transaction hash it calculates, with pure ML-DSA and an empty context (see [ML_DSA_44.md](ML_DSA_44.md)).

This command is invoked in two steps:

- Send derivation path.
- Send transaction intent data (see [chunks](#transaction-data-chunks)). This command can be sent one or more times,
  depending on the size of the transaction intent.

APDU for derivation path:

| CLA  | INS  | P1   | P2   | Data                                                         |
|------|------|------|------|--------------------------------------------------------------|
| 0xAA | 0xB2 | 0x00 | 0x00 | Derivation path (see [format](#derivation-path-format))      |

APDU for transaction intent data:

| CLA                                                     | INS  | P1   | P2   | Data                          |
|---------------------------------------------------------|------|------|------|-------------------------------|
| 0xAB - for intermediate chunks<br>0xAC - for last chunk | 0xB2 | 0x00 | 0x00 | Transaction intent data chunk |

Upon successful sign, the last packet returns (34 bytes):

| Data      | Description                                        |
|-----------|----------------------------------------------------|
| byte 0-1  | Signature length, big endian (`0x0974` = 2420)     |
| byte 2-33 | Calculated digest (the signed transaction hash)    |

The signature is then read with [GetMlDsaChunk](#getmldsachunk), chunks 0-9. The public key is not returned by
this command; use [GetPubKeyMlDsa44](#getpubkeymldsa44).

If user rejects the sign request, then the device returns error code 0x6e50 (User rejected the sign request) and
no signature is stored (GetMlDsaChunk answers `0x6E80`).
