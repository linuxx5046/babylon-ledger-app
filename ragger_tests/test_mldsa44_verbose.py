"""ML-DSA-44 SignTx in verbose mode: the user rejects the streaming review.

Observed in Speculos (/events) on 2026-12-08 with simple_transfer.txn (2 packets):
- Nano S Plus: the verbose review has no reject during the stream. Packet 1 shows
  "Review transaction" + 8 instruction pages (9 screens, 9 right clicks) and answers 9000;
  the reject is "Reject transaction" after "Sign transaction", in packet 2 -> 0x6E50.
- Touch (Stax, Flex, Apex P): "Reject" is on the review pages; rejecting during packet 1
  ("Reject" -> "Yes, reject") answers 0x6E50 to packet 1 (titled_message::is_rejected path).
In both cases the device goes back to home and no signature is left (GetChunk 0x6E80).

Separate module on purpose: verbose mode is a persistent setting and must not leak into
the summary-mode tests of test_mldsa44.py.
"""
from ragger.bip import pack_derivation_path
from ragger.error import ExceptionRAPDU
from ragger.navigator import NavInsID

from navigation import (ROOT_SCREENSHOT_PATH, check_back_home, enable_verbose_mode, is_nano,
                        reject_review)
from test_mldsa44 import (CLA, CLA_CONTINUATION, CLA_LAST, DATA_PATH, INS_GET_CHUNK,
                          INS_SIGN_TX_MLDSA44, MLDSA44_PATH, SW_MLDSA_NO_DATA,
                          SW_TX_SIGN_USER_REJECTED, expect_status, skip_on_nanox)

# simple_transfer.txn, packet 1 on Nano S Plus: "Review transaction" + 8 instruction pages.
NANO_PACKET1_SCREENS = 9


def test_mldsa44_sign_tx_verbose_rejected_by_user(backend, navigator, test_name):
    skip_on_nanox(backend)
    enable_verbose_mode(backend, navigator)

    backend.exchange(cla=CLA, ins=INS_SIGN_TX_MLDSA44, data=pack_derivation_path(MLDSA44_PATH))
    txn = DATA_PATH.joinpath("simple_transfer.txn").read_bytes()
    assert len(txn) // 255 + 1 == 2, "this test is written for a 2-packet transaction"
    packet1, packet2 = txn[:255], txn[255:]

    try:
        if is_nano(backend):
            # Packet 1: review its instructions to the end of the stream (answers 9000).
            with backend.exchange_async(cla=CLA_CONTINUATION, ins=INS_SIGN_TX_MLDSA44,
                                        data=packet1):
                navigator.navigate_and_compare(
                    ROOT_SCREENSHOT_PATH, test_name,
                    [NavInsID.RIGHT_CLICK] * NANO_PACKET1_SCREENS,
                    screen_change_after_last_instruction=False)
            # Packet 2: rest of the review, then "Reject transaction".
            with backend.exchange_async(cla=CLA_LAST, ins=INS_SIGN_TX_MLDSA44, data=packet2):
                reject_review(backend, navigator, f"{test_name}_packet2")
        else:
            # Touch: reject in the middle of the review, while packet 1 is pending.
            with backend.exchange_async(cla=CLA_CONTINUATION, ins=INS_SIGN_TX_MLDSA44,
                                        data=packet1):
                reject_review(backend, navigator, test_name)
    except ExceptionRAPDU as e:
        assert e.status == SW_TX_SIGN_USER_REJECTED, \
            f"expected 0x{SW_TX_SIGN_USER_REJECTED:04X}, got 0x{e.status:04X}"
    else:
        raise AssertionError("expected 0x6E50 and the app did not reject")

    check_back_home(navigator, test_name)
    expect_status(SW_MLDSA_NO_DATA, backend.exchange, cla=CLA, ins=INS_GET_CHUNK, p1=0)
