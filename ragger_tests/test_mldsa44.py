"""ML-DSA-44 (FIPS 204): GetPubKey (0xB1), SignTx (0xB2) and GetChunk (0xB0).

Available on Nano S Plus, Stax, Flex and Apex P. Not on Nano X (not enough stack to sign):
there the INS must be unknown (0x6E01).

Expected public keys are NOT hardcoded: they are derived here, independently of the device,
from the test seed:
    BIP39 seed (PBKDF2-HMAC-SHA512, empty passphrase)
    -> SLIP-10 ed25519 private key of the ML-DSA path   (= xi, 32 bytes)
    -> FIPS 204 ML-DSA.KeyGen_internal(xi)               (dilithium-py key_derive)
The SLIP-10 helper is first checked against the device ed25519 test vectors
(test_get_public_key_ed25519.py), so a mismatch points at the device, not at the helper.

Signatures are verified with dilithium-py (pure ML-DSA, empty context) over the 32-byte
transaction hash returned by the device.
"""
import hashlib
import hmac
import unicodedata
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from dilithium_py.ml_dsa import ML_DSA_44
from ledgered.devices import DeviceType
from ragger.bip import pack_derivation_path
from ragger.conftest import configuration
from ragger.error import ExceptionRAPDU

from navigation import review_and_approve, reject_blind_signing_choice, reject_review, check_back_home


CLA = 0xAA
CLA_CONTINUATION = 0xAB
CLA_LAST = 0xAC

INS_GET_PUB_KEY_ED25519 = 0x21
INS_GET_APP_VERSION = 0x10
INS_GET_CHUNK = 0xB0
INS_GET_PUB_KEY_MLDSA44 = 0xB1
INS_SIGN_TX_MLDSA44 = 0xB2

SW_BAD_INS = 0x6E01
SW_BAD_P1P2 = 0x6E02
SW_BAD_BIP32_PATH_KEY_TYPE = 0x6E16
SW_BAD_TX_SIGN_HASH_SIGN_STATE = 0x6E38
SW_TX_SIGN_USER_REJECTED = 0x6E50
SW_MLDSA_NO_DATA = 0x6E80

MLDSA44_PK_LEN = 1312
MLDSA44_SIG_LEN = 2420
HASH_LEN = 32
CHUNK_LEN = 250

# Key kind 1552' = ML_DSA_44_TX_SIGNING (provisional, ASCII sum of the name).
MLDSA44_PATH = "m/44'/1022'/12'/525'/1552'/0'"
ED25519_TX_PATH = "m/44'/1022'/12'/525'/1460'/0'"
# From test_get_public_key_ed25519.py (device vector for ED25519_TX_PATH).
ED25519_TX_PATH_PUBKEY = "451152a1cef7be603205086d4ebac0a0b78fda2ff4684b9dea5ca9ef003d4e7d"

DATA_PATH = Path(__file__).parent.joinpath("data")


# ---------------------------------------------------------------- reference derivation

def parse_path(path: str) -> list:
    out = []
    for part in path.split("/")[1:]:
        hardened = part.endswith("'")
        index = int(part.rstrip("'"))
        out.append(index | 0x80000000 if hardened else index)
    return out


def bip39_seed(mnemonic: str, passphrase: str = "") -> bytes:
    m = unicodedata.normalize("NFKD", mnemonic).encode()
    s = unicodedata.normalize("NFKD", "mnemonic" + passphrase).encode()
    return hashlib.pbkdf2_hmac("sha512", m, s, 2048)


def slip10_ed25519_private(seed: bytes, path: str) -> bytes:
    digest = hmac.new(b"ed25519 seed", seed, hashlib.sha512).digest()
    key, chain = digest[:32], digest[32:]
    for index in parse_path(path):
        assert index & 0x80000000, "SLIP-10 ed25519 only supports hardened derivation"
        digest = hmac.new(chain, b"\x00" + key + index.to_bytes(4, "big"), hashlib.sha512).digest()
        key, chain = digest[:32], digest[32:]
    return key


def reference_seed() -> bytes:
    return bip39_seed(configuration.OPTIONAL.CUSTOM_SEED)


def expected_mldsa44_public_key(path: str) -> bytes:
    xi = slip10_ed25519_private(reference_seed(), path)
    pk, _sk = ML_DSA_44.key_derive(xi)
    return pk


# ---------------------------------------------------------------- device helpers

def is_nanox(backend) -> bool:
    return backend.device.type == DeviceType.NANOX


def skip_on_nanox(backend):
    if is_nanox(backend):
        pytest.skip("ML-DSA is not available on Nano X")


def read_output(backend, total: int) -> bytes:
    """Reads the pending ML-DSA output with GetChunk (P1 = chunk index)."""
    out = b""
    index = 0
    while len(out) < total:
        chunk = backend.exchange(cla=CLA, ins=INS_GET_CHUNK, p1=index).data
        assert len(chunk) == min(CHUNK_LEN, total - len(out)), f"chunk {index}: {len(chunk)} bytes"
        out += bytes(chunk)
        index += 1
    return out


def get_public_key(backend, path: str = MLDSA44_PATH) -> bytes:
    rc = backend.exchange(cla=CLA, ins=INS_GET_PUB_KEY_MLDSA44, data=pack_derivation_path(path)).data
    assert len(rc) == 2, f"GetPubKey reply must be the length only, got {len(rc)} bytes"
    total = int.from_bytes(rc[0:2], "big")
    assert total == MLDSA44_PK_LEN
    return read_output(backend, total)


def sign_tx(backend, navigator, file_name: str, test_name: str, path: str = MLDSA44_PATH):
    """Returns (hash, signature) or None if the app answered with the blind-signing choice."""
    backend.exchange(cla=CLA, ins=INS_SIGN_TX_MLDSA44, data=pack_derivation_path(path))

    txn = DATA_PATH.joinpath(file_name).read_bytes()
    num_chunks = len(txn) // 255 + 1

    for i in range(num_chunks):
        chunk = txn[i * 255:(i + 1) * 255]
        if i != num_chunks - 1:
            backend.exchange(cla=CLA_CONTINUATION, ins=INS_SIGN_TX_MLDSA44, data=chunk)
        else:
            with backend.exchange_async(cla=CLA_LAST, ins=INS_SIGN_TX_MLDSA44, data=chunk):
                review_and_approve(backend, navigator, test_name, "Sign transaction")

    rc = backend.last_async_response.data
    assert len(rc) == 2 + HASH_LEN, f"SignTx reply must be length + hash, got {len(rc)} bytes"
    sig_len = int.from_bytes(rc[0:2], "big")
    assert sig_len == MLDSA44_SIG_LEN
    digest = bytes(rc[2:2 + HASH_LEN])
    signature = read_output(backend, sig_len)
    return digest, signature


def check_sign_tx(backend, navigator, test_name, file_name):
    skip_on_nanox(backend)

    pk = get_public_key(backend)
    assert pk == expected_mldsa44_public_key(MLDSA44_PATH)

    digest, signature = sign_tx(backend, navigator, file_name, test_name)

    assert ML_DSA_44.verify(pk, digest, signature), "ML-DSA-44 signature does not verify"
    tampered = bytes([digest[0] ^ 1]) + digest[1:]
    assert not ML_DSA_44.verify(pk, tampered, signature), "signature verifies a different hash"


def expect_status(status, function, *args, **kwargs):
    with pytest.raises(ExceptionRAPDU) as error:
        function(*args, **kwargs)
    assert error.value.status == status, \
        f"expected 0x{status:04X}, got 0x{error.value.status:04X}"


# ---------------------------------------------------------------- reference helper check

def test_mldsa44_reference_slip10_matches_device_ed25519_vector():
    """The SLIP-10 helper reproduces a device ed25519 vector, so it derives like the device."""
    private = slip10_ed25519_private(reference_seed(), ED25519_TX_PATH)
    public = ed25519.Ed25519PrivateKey.from_private_bytes(private).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    assert public.hex() == ED25519_TX_PATH_PUBKEY


# ---------------------------------------------------------------- GetPubKey

@pytest.mark.parametrize("path", [
    "m/44'/1022'/12'/525'/1552'/0'",
    "m/44'/1022'/12'/525'/1552'/1'",
    "m/44'/1022'/12'/618'/1552'/0'",
    "m/44'/1022'/1'/525'/1552'/0'",
])
def test_mldsa44_get_public_key(backend, path):
    skip_on_nanox(backend)
    assert get_public_key(backend, path) == expected_mldsa44_public_key(path)


def test_mldsa44_get_public_key_is_deterministic(backend):
    skip_on_nanox(backend)
    assert get_public_key(backend) == get_public_key(backend)


# ---------------------------------------------------------------- SignTx

def test_mldsa44_sign_tx_simple_transfer(backend, navigator, test_name):
    check_sign_tx(backend, navigator, test_name, "simple_transfer.txn")


def test_mldsa44_sign_tx_simple_transfer_new_format(backend, navigator, test_name):
    check_sign_tx(backend, navigator, test_name, "simple_transfer_new_format.txn")


def test_mldsa44_sign_tx_simple_transfer_nft(backend, navigator, test_name):
    check_sign_tx(backend, navigator, test_name, "simple_transfer_nft.txn")


def test_mldsa44_sign_tx_simple_transfer_nft_by_id(backend, navigator, test_name):
    check_sign_tx(backend, navigator, test_name, "simple_transfer_nft_by_id.txn")


def test_mldsa44_sign_tx_simple_transfer_with_multiple_locked_fees(backend, navigator, test_name):
    check_sign_tx(backend, navigator, test_name, "simple_transfer_with_multiple_locked_fees.txn")


def test_mldsa44_sign_tx_call_function_blind_signing_disabled(backend, navigator, test_name):
    """Same blind-signing policy as ed25519: warning, 0x6E38 on reject, back to home."""
    skip_on_nanox(backend)
    backend.exchange(cla=CLA, ins=INS_SIGN_TX_MLDSA44, data=pack_derivation_path(MLDSA44_PATH))
    txn = DATA_PATH.joinpath("call_function.txn").read_bytes()
    num_chunks = len(txn) // 255 + 1
    for i in range(num_chunks - 1):
        backend.exchange(cla=CLA_CONTINUATION, ins=INS_SIGN_TX_MLDSA44,
                         data=txn[i * 255:(i + 1) * 255])
    last = txn[(num_chunks - 1) * 255:]
    try:
        with backend.exchange_async(cla=CLA_LAST, ins=INS_SIGN_TX_MLDSA44, data=last):
            reject_blind_signing_choice(backend, navigator, test_name)
    except ExceptionRAPDU as e:
        assert e.status == SW_BAD_TX_SIGN_HASH_SIGN_STATE, \
            f"expected 0x{SW_BAD_TX_SIGN_HASH_SIGN_STATE:04X}, got 0x{e.status:04X}"
    else:
        raise AssertionError("expected 0x6E38 and the app signed")
    check_back_home(navigator, test_name)
    # Nothing to read after a rejected signing.
    expect_status(SW_MLDSA_NO_DATA, backend.exchange, cla=CLA, ins=INS_GET_CHUNK, p1=0)

def test_mldsa44_sign_tx_rejected_by_user(backend, navigator, test_name):
    """The user rejects the review: 0x6E50, back to home, and no signature left to read."""
    skip_on_nanox(backend)
    backend.exchange(cla=CLA, ins=INS_SIGN_TX_MLDSA44, data=pack_derivation_path(MLDSA44_PATH))
    txn = DATA_PATH.joinpath("simple_transfer.txn").read_bytes()
    num_chunks = len(txn) // 255 + 1
    for i in range(num_chunks - 1):
        backend.exchange(cla=CLA_CONTINUATION, ins=INS_SIGN_TX_MLDSA44,
                         data=txn[i * 255:(i + 1) * 255])
    last = txn[(num_chunks - 1) * 255:]
    try:
        with backend.exchange_async(cla=CLA_LAST, ins=INS_SIGN_TX_MLDSA44, data=last):
            reject_review(backend, navigator, test_name)
    except ExceptionRAPDU as e:
        assert e.status == SW_TX_SIGN_USER_REJECTED, \
            f"expected 0x{SW_TX_SIGN_USER_REJECTED:04X}, got 0x{e.status:04X}"
    else:
        raise AssertionError("expected 0x6E50 and the app signed")
    check_back_home(navigator, test_name)
    expect_status(SW_MLDSA_NO_DATA, backend.exchange, cla=CLA, ins=INS_GET_CHUNK, p1=0)
# ---------------------------------------------------------------- key separation (security rule)

def test_mldsa44_get_public_key_rejects_ed25519_key_kind(backend):
    skip_on_nanox(backend)
    expect_status(SW_BAD_BIP32_PATH_KEY_TYPE, backend.exchange, cla=CLA,
                  ins=INS_GET_PUB_KEY_MLDSA44, data=pack_derivation_path(ED25519_TX_PATH))


def test_mldsa44_sign_tx_rejects_ed25519_key_kind(backend):
    skip_on_nanox(backend)
    expect_status(SW_BAD_BIP32_PATH_KEY_TYPE, backend.exchange, cla=CLA,
                  ins=INS_SIGN_TX_MLDSA44, data=pack_derivation_path(ED25519_TX_PATH))


def test_ed25519_get_public_key_rejects_mldsa_key_kind(backend):
    """The ed25519 public key of an ML-DSA path would expose xi: never derivable."""
    expect_status(SW_BAD_BIP32_PATH_KEY_TYPE, backend.exchange, cla=CLA,
                  ins=INS_GET_PUB_KEY_ED25519, data=pack_derivation_path(MLDSA44_PATH))


# ---------------------------------------------------------------- GetChunk

def test_mldsa44_get_chunk_without_output(backend):
    skip_on_nanox(backend)
    backend.exchange(cla=CLA, ins=INS_GET_APP_VERSION)
    expect_status(SW_MLDSA_NO_DATA, backend.exchange, cla=CLA, ins=INS_GET_CHUNK, p1=0)


def test_mldsa44_get_chunk_out_of_range(backend):
    skip_on_nanox(backend)
    backend.exchange(cla=CLA, ins=INS_GET_PUB_KEY_MLDSA44, data=pack_derivation_path(MLDSA44_PATH))
    last_index = (MLDSA44_PK_LEN - 1) // CHUNK_LEN
    backend.exchange(cla=CLA, ins=INS_GET_CHUNK, p1=last_index)
    expect_status(SW_BAD_P1P2, backend.exchange, cla=CLA, ins=INS_GET_CHUNK, p1=last_index + 1)


def test_mldsa44_get_chunk_invalidated_by_other_command(backend):
    skip_on_nanox(backend)
    backend.exchange(cla=CLA, ins=INS_GET_PUB_KEY_MLDSA44, data=pack_derivation_path(MLDSA44_PATH))
    backend.exchange(cla=CLA, ins=INS_GET_APP_VERSION)
    expect_status(SW_MLDSA_NO_DATA, backend.exchange, cla=CLA, ins=INS_GET_CHUNK, p1=0)


# ---------------------------------------------------------------- Nano X

@pytest.mark.parametrize("ins", [INS_GET_CHUNK, INS_GET_PUB_KEY_MLDSA44, INS_SIGN_TX_MLDSA44])
def test_mldsa44_not_available_on_nanox(backend, ins):
    if not is_nanox(backend):
        pytest.skip("Nano X only")
    expect_status(SW_BAD_INS, backend.exchange, cla=CLA, ins=ins,
                  data=pack_derivation_path(MLDSA44_PATH))
