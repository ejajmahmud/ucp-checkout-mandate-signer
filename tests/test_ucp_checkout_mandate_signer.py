"""Unit tests for ucp-checkout-mandate-signer."""
import io
import json
import unittest
from contextlib import redirect_stdout

from ucp_checkout_mandate_signer import (
    MandateError,
    MandatePolicy,
    MandateSignerLedger,
    SignedMandate,
)
from ucp_checkout_mandate_signer.cli import main as cli_main


class TestUcpCheckoutMandateSigner(unittest.TestCase):
    def test_issue_and_verify_reconciles_daily_spend(self) -> None:
        ledger = MandateSignerLedger("super-secret-ucp-key")
        policy = MandatePolicy(
            allowed_merchants=("m1",),
            allowed_currencies=("USD",),
            per_tx_limit_minor=10000,
            daily_limit_minor=15000,
        )
        m1 = ledger.issue_mandate(
            "id-1", "cart", "did:buyer:1", "m1", "USD",
            line_items=[{"sku": "A", "qty": 2, "unit_price_minor": 4000}],
            now=1_700_000_000,
        )
        r1 = ledger.verify_and_consume(m1, policy, now=1_700_000_010)
        self.assertTrue(r1.authorized)
        self.assertEqual(r1.amount_minor, 8000)
        self.assertEqual(r1.remaining_daily_minor, 7000)

        m2 = ledger.issue_mandate(
            "id-2", "intent", "did:buyer:1", "m1", "USD", amount_minor=8000, now=1_700_000_020
        )
        r2 = ledger.verify_and_consume(m2, policy, now=1_700_000_025)
        self.assertFalse(r2.authorized)
        self.assertTrue(any("Daily spend" in e for e in r2.errors))

    def test_blocks_tampering_expiry_and_disallowed_merchant(self) -> None:
        ledger = MandateSignerLedger("super-secret-ucp-key")
        policy = MandatePolicy(allowed_merchants=("trusted_shop",), allowed_currencies=("EUR",))
        m = ledger.issue_mandate(
            "id-3", "cart", "did:buyer:2", "evil_shop", "USD",
            line_items=[{"sku": "B", "qty": 1, "unit_price_minor": 500}],
            ttl_seconds=30,
            now=1000,
        )
        tampered_payload = dict(m.payload)
        tampered_payload["amount_minor"] = 1
        res = ledger.verify_and_consume(SignedMandate(tampered_payload, m.signature, m.key_id), policy, now=1200)
        self.assertFalse(res.authorized)
        joined = " ".join(res.errors)
        self.assertIn("HMAC-SHA256", joined)
        self.assertIn("expired", joined)
        self.assertIn("Currency", joined)
        self.assertIn("Merchant", joined)

    def test_replay_protection_blocks_second_use(self) -> None:
        ledger = MandateSignerLedger("super-secret-ucp-key")
        policy = MandatePolicy(allowed_merchants=("m1",))
        m = ledger.issue_mandate("id-4", "intent", "did:buyer:3", "m1", "USD", amount_minor=1000, now=500)
        self.assertTrue(ledger.verify_and_consume(m, policy, now=505).authorized)
        replay = ledger.verify_and_consume(m, policy, now=506)
        self.assertFalse(replay.authorized)
        self.assertTrue(any("already been consumed" in e for e in replay.errors))

    def test_bad_math_raises_and_cli_demo(self) -> None:
        ledger = MandateSignerLedger("super-secret-ucp-key")
        with self.assertRaises(MandateError):
            ledger.issue_mandate(
                "id-bad", "cart", "did:x", "m1", "USD",
                amount_minor=999,
                line_items=[{"sku": "A", "qty": 1, "unit_price_minor": 100}],
            )

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--demo"])
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertTrue(out["demo"])
        self.assertEqual(len(out["results"]), 3)


if __name__ == "__main__":
    unittest.main()
