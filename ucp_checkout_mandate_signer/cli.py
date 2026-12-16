"""CLI entrypoint for ucp-checkout-mandate-signer."""
import argparse
import json
import sys
import time
from pathlib import Path
from typing import List, Optional

from .core import MandateError, MandatePolicy, MandateSignerLedger, SignedMandate


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ucp-checkout-mandate-signer",
        description="Sign and verify UCP/AP2 agentic commerce checkout mandates.",
    )
    parser.add_argument("--demo", action="store_true", help="Run cart signing, ceiling block, and replay demo")
    parser.add_argument("--verify", type=str, help="Path to signed mandate JSON file")
    parser.add_argument("--secret", type=str, default="ucp-demo-signing-secret", help="HMAC signing secret")
    parser.add_argument("--per-tx-limit", type=int, default=50000, help="Per-transaction limit in minor units")
    parser.add_argument("--daily-limit", type=int, default=100000, help="Daily spend limit in minor units")
    parser.add_argument("--merchants", type=str, default="merch_acme,merch_books", help="Allowed merchant IDs")
    args = parser.parse_args(argv)

    ledger = MandateSignerLedger(secret=args.secret)
    merchants = tuple(m.strip() for m in args.merchants.split(",") if m.strip())
    policy = MandatePolicy(
        allowed_merchants=merchants,
        per_tx_limit_minor=args.per_tx_limit,
        daily_limit_minor=args.daily_limit,
    )

    if args.demo:
        now = int(time.time())
        m_ok = ledger.issue_mandate(
            mandate_id="ucp-cart-001",
            mandate_type="cart",
            subject_did="did:web:buyer.example",
            merchant_id="merch_acme",
            currency="USD",
            line_items=[{"sku": "USB-C-HUB", "qty": 2, "unit_price_minor": 4500}],
            ttl_seconds=300,
            now=now,
        )
        r_ok = ledger.verify_and_consume(m_ok, policy, now=now + 2)
        r_replay = ledger.verify_and_consume(m_ok, policy, now=now + 3)

        m_over = ledger.issue_mandate(
            mandate_id="ucp-cart-002",
            mandate_type="cart",
            subject_did="did:web:buyer.example",
            merchant_id="merch_unknown",
            currency="USD",
            line_items=[{"sku": "GPU-RIG", "qty": 1, "unit_price_minor": 99000}],
            ttl_seconds=300,
            now=now,
        )
        r_over = ledger.verify_and_consume(m_over, policy, now=now + 4)

        print(
            json.dumps(
                {
                    "demo": True,
                    "results": [
                        {"case": "approved_cart_checkout", "verdict": r_ok.to_dict()},
                        {"case": "blocked_replay", "verdict": r_replay.to_dict()},
                        {"case": "blocked_merchant_and_ceiling", "verdict": r_over.to_dict()},
                    ],
                },
                indent=2,
            )
        )
        return 0

    if not args.verify:
        parser.error("Provide --verify <file.json> or --demo")

    try:
        raw = json.loads(Path(args.verify).read_text(encoding="utf-8"))
        signed = SignedMandate(
            payload=raw["payload"],
            signature=raw["signature"],
            key_id=raw.get("key_id", "ucp-k1"),
        )
        res = ledger.verify_and_consume(signed, policy)
    except (OSError, KeyError, json.JSONDecodeError, MandateError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 1

    print(json.dumps(res.to_dict(), indent=2))
    return 0 if res.authorized else 1


if __name__ == "__main__":
    raise SystemExit(main())
