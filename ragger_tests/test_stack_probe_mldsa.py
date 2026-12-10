"""Stack used by ML-DSA-44 signing (requires a build with --features stack_probe).

Usage (inside ragger_tests/), after `cargo ledger build <device> -- --features stack_probe`:
    pytest test_stack_probe_mldsa.py --device stax -s
The navigation and snapshots are the ones of test_mldsa44_sign_tx_simple_transfer, so this works
on touch devices too (test_stack_probe.py only navigates Nano devices).
"""
import pytest
from ragger.error import ExceptionRAPDU

from test_mldsa44 import sign_tx, skip_on_nanox
from test_stack_probe import CLA_PROBE, INS_PAINT, measure, paint

SNAPSHOTS = "test_mldsa44_sign_tx_simple_transfer"


def test_stack_probe_mldsa44_sign_tx(backend, navigator):
    skip_on_nanox(backend)
    try:
        backend.exchange(cla=CLA_PROBE, ins=INS_PAINT)
    except ExceptionRAPDU as e:
        if e.status == 0x6E01:
            pytest.skip("app built without --features stack_probe")
        raise

    paint(backend)
    sign_tx(backend, navigator, "simple_transfer.txn", SNAPSHOTS)
    total, used, free = measure(backend)
    print(f"\n[STACK] SignTx ML-DSA-44 simple_transfer.txn  total {total:>6} | máx usada {used:>6} | libre mín {free:>6}")
