"""Off-device check of the DER -> r||s conversion in src/crypto/secp256k1.rs (KeyPairSecp256k1::sign).

Signs random 32-byte hashes with secp256k1 (random k, like CX_RND_TRNG), normalizes s to low-S
(see LOW_S below), encodes DER, applies the app's parsing logic byte for byte, and verifies the result
the same way as ragger_tests/test_sign_tx_secp256k1.py (encode_dss_signature + verify).

Usage: python3 der_parse_check.py [number_of_signatures] [--fixed]
"""
import os
import sys
from collections import Counter

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
LOW_S = True  # Assumption: the SDK returns low-S signatures (otherwise s_len == 33 would break half of them).

DER_MAX_LEN = 72
MAX_DER_OFFSET = DER_MAX_LEN - 32
WORK_BUFFER_LEN = 255


def app_parse(der: bytes) -> bytes:
    """Same logic as secp256k1.rs lines 96-121. Returns r||s (64 bytes) as appended by the app."""
    work_buffer = bytearray(WORK_BUFFER_LEN)  # content after the DER is unknown on the device; zeros here
    work_buffer[:len(der)] = der

    index_r_len = 3
    r_len = work_buffer[index_r_len]
    r_start = index_r_len + 1
    index_s_len = r_start + r_len + 1
    s_start = index_s_len + 1

    if r_len == 33:
        r_start += 1

    if r_start > MAX_DER_OFFSET or s_start > MAX_DER_OFFSET:
        raise ValueError("BadSDKResponse")

    return bytes(work_buffer[r_start:r_start + 32] + work_buffer[s_start:s_start + 32])


def fixed_parse(der: bytes) -> bytes:
    """Proposed fix (der_to_r_s / der_integer in secp256k1.rs)."""
    if len(der) < 2 or der[0] != 0x30 or der[1] != len(der) - 2:
        raise ValueError("BadSDKResponse")

    def der_integer(data):
        if len(data) < 2 or data[0] != 0x02:
            raise ValueError("BadSDKResponse")
        n = data[1]
        value = data[2:2 + n]
        if len(value) != n:
            raise ValueError("BadSDKResponse")
        value = value.lstrip(b"\x00")
        if len(value) > 32:
            raise ValueError("BadSDKResponse")
        return value.rjust(32, b"\x00"), data[2 + n:]

    r, rest = der_integer(der[2:])
    s, rest = der_integer(rest)
    if rest:
        raise ValueError("BadSDKResponse")
    return r + s


def main():
    fixed = "--fixed" in sys.argv
    args = [a for a in sys.argv[1:] if a != "--fixed"]
    count = int(args[0]) if args else 20000
    parse = fixed_parse if fixed else app_parse
    print("parser:", "proposed fix" if fixed else "current app code")
    key = ec.generate_private_key(ec.SECP256K1())
    pub = key.public_key()

    stats = Counter()
    examples = {}

    for _ in range(count):
        digest = os.urandom(32)
        r, s = utils.decode_dss_signature(key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256()))))
        if LOW_S and s > N // 2:
            s = N - s
        der = utils.encode_dss_signature(r, s)
        r_len, s_len = der[3], der[5 + der[3]]

        rs = parse(der)
        r2 = int.from_bytes(rs[:32], "big")
        s2 = int.from_bytes(rs[32:], "big")
        try:
            pub.verify(utils.encode_dss_signature(r2, s2), digest,
                       ec.ECDSA(utils.Prehashed(hashes.SHA256())))
            ok = True
        except InvalidSignature:
            ok = False

        kind = f"r_len={r_len} s_len={s_len}"
        stats[(kind, ok)] += 1
        if not ok and kind not in examples:
            examples[kind] = der.hex()

    print(f"signatures: {count}")
    for (kind, ok), n in sorted(stats.items()):
        print(f"  {kind:22s} {'valid  ' if ok else 'INVALID'} {n:6d}  ({n / count:.4%})")
    invalid = sum(n for (_, ok), n in stats.items() if not ok)
    if invalid:
        print(f"invalid total: {invalid} ({invalid / count:.4%}, about 1 in {count // invalid})")
    else:
        print("invalid total: 0")
    for kind, der in examples.items():
        print(f"  example DER for {kind}: {der}")


if __name__ == "__main__":
    main()
