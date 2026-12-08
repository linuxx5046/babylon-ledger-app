"""Stress test for the Secp256k1 DER -> r||s conversion (src/crypto/secp256k1.rs, der_to_r_s).

With the old conversion about 1 signature in 170 was invalid: r or s shorter than 32 bytes in DER
(random k makes them appear by chance). This test signs the same transaction many times, verifies every
signature and counts how many of them had a short r or s, so a green run also shows that those cases
were actually exercised.

Not part of the normal test run: the file name does not start with "test_", so pytest only runs it when
it is named explicitly:

    STRESS_N=500 pytest stress_secp256k1.py --device nanosp -q -s

Navigation and snapshots are the ones of test_sign_tx_secp256k1_simple_transfer (compared, not regenerated).
"""
import os

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from test_sign_tx_secp256k1 import read_file, send_derivation_path, send_tx_intent

STRESS_N = int(os.environ.get("STRESS_N", "500"))
PATH = "m/44'/1022'/10'/525'/1238'"
TXN_FILE = "simple_transfer.txn"
CLICK_COUNT = 13
SNAPSHOT_NAME = "test_sign_tx_secp256k1_simple_transfer"

STATS = {"signatures": 0, "short_r": 0, "short_s": 0}


@pytest.fixture(scope="module", autouse=True)
def report():
    yield
    n = STATS["signatures"]
    print(f"\nsecp256k1 stress: {n} signatures verified, "
          f"r shorter than 32 bytes in DER: {STATS['short_r']}, "
          f"s shorter than 32 bytes in DER: {STATS['short_s']} "
          f"(expected with the old code: about {n / 170:.1f} invalid)")


@pytest.mark.parametrize("i", range(STRESS_N))
def test_secp256k1_sign_stress(backend, navigator, i):
    send_derivation_path(backend, PATH, navigator)
    rc = send_tx_intent(read_file(TXN_FILE), CLICK_COUNT, backend, navigator, SNAPSHOT_NAME)

    assert len(rc) == 130, f"unexpected response length {len(rc)}"
    r = int.from_bytes(rc[1:33], "big")
    s = int.from_bytes(rc[33:65], "big")
    pubkey = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), bytes(rc[65:98]))

    der = utils.encode_dss_signature(r, s)
    r_len, s_len = der[3], der[5 + der[3]]

    # Raises InvalidSignature (test fails) if the device returned a wrong r or s.
    pubkey.verify(der, bytes(rc[98:130]), ec.ECDSA(utils.Prehashed(hashes.SHA256())))

    STATS["signatures"] += 1
    STATS["short_r"] += r_len < 32
    STATS["short_s"] += s_len < 32
