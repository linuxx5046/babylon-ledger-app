"""Derivation paths with more elements than the app can hold (MAX_BIP32_PATH_LEN = 8).

Before the fix, Bip32Path::read copied path_len elements into a [u32; 8] array without checking
path_len, so a path with 9..=63 elements made the app panic and exit. It must answer
0x6E10 (BadBip32PathLen) instead and keep running.
"""
import pytest
from ragger.error import ExceptionRAPDU

CLA = 0xAA
INS_GET_APP_VERSION = 0x10
INS_GET_PUB_KEY_ED25519 = 0x21
INS_GET_PUB_KEY_SECP256K1 = 0x31

SW_BAD_BIP32_PATH_LEN = 0x6E10

HARDENED = 0x80000000


def raw_path(n_elements: int) -> bytes:
    """Path encoded as the app expects it: count byte + n big-endian u32 elements."""
    return bytes([n_elements]) + b"".join(
        (HARDENED | i).to_bytes(4, "big") for i in range(n_elements))


@pytest.mark.parametrize("ins", [INS_GET_PUB_KEY_ED25519, INS_GET_PUB_KEY_SECP256K1])
@pytest.mark.parametrize("n_elements", [8, 9, 63])
def test_bip32_path_too_long_is_rejected(backend, ins, n_elements):
    with pytest.raises(ExceptionRAPDU) as e:
        backend.exchange(cla=CLA, ins=ins, data=raw_path(n_elements))
    assert e.value.status == SW_BAD_BIP32_PATH_LEN, \
        f"expected 0x{SW_BAD_BIP32_PATH_LEN:04X}, got 0x{e.value.status:04X}"

    # The app must still be running: a panic would have closed it.
    assert len(backend.exchange(cla=CLA, ins=INS_GET_APP_VERSION).data) == 3
