"""Core HMAC-SHA256 mandate signer, verifier, and daily spend ledger for UCP/AP2 commerce."""
import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple


ALLOWED_MANDATE_TYPES: Set[str] = {"intent", "cart"}
ISO_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")


class MandateError(ValueError):
    """Raised when mandate construction inputs are invalid."""


@dataclass(frozen=True)
class MandatePolicy:
    """Buyer spending and merchant authorization policy for UCP mandates."""

    allowed_merchants: Tuple[str, ...] = ()
    allowed_currencies: Tuple[str, ...] = ("USD", "EUR", "GBP")
    per_tx_limit_minor: int = 50000
    daily_limit_minor: int = 200000
    require_line_items_for_cart: bool = True
    max_clock_skew_seconds: int = 30


@dataclass(frozen=True)
class SignedMandate:
    """Cryptographically signed UCP/AP2 checkout mandate."""

    payload: Dict[str, Any]
    signature: str
    key_id: str

    def to_dict(self) -> Dict[str, Any]:
        return {"payload": self.payload, "signature": self.signature, "key_id": self.key_id}


@dataclass(frozen=True)
class MandateVerificationResult:
    """Authorization outcome for a UCP checkout mandate verification."""

    authorized: bool
    mandate_id: str
    mandate_type: str
    merchant_id: str
    currency: str
    amount_minor: int
    remaining_daily_minor: int
    errors: Tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "authorized": self.authorized,
            "mandate_id": self.mandate_id,
            "mandate_type": self.mandate_type,
            "merchant_id": self.merchant_id,
            "currency": self.currency,
            "amount_minor": self.amount_minor,
            "remaining_daily_minor": self.remaining_daily_minor,
            "errors": list(self.errors),
        }


def compute_line_items_total(line_items: Sequence[Mapping[str, Any]]) -> int:
    """Compute exact integer minor-unit sum across cart line items."""
    total = 0
    for idx, item in enumerate(line_items):
        if not isinstance(item, Mapping):
            raise MandateError(f"line_items[{idx}] must be an object")
        qty = item.get("qty")
        unit_price = item.get("unit_price_minor")
        if not isinstance(qty, int) or isinstance(qty, bool) or qty <= 0:
            raise MandateError(f"line_items[{idx}].qty must be a positive integer")
        if not isinstance(unit_price, int) or isinstance(unit_price, bool) or unit_price < 0:
            raise MandateError(f"line_items[{idx}].unit_price_minor must be a non-negative integer")
        total += qty * unit_price
    return total


def _canonical_json(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


class MandateSignerLedger:
    """Signs UCP/AP2 mandates and enforces spend ceilings, allowlists, and replay protection."""

    def __init__(self, secret: str, key_id: str = "ucp-k1") -> None:
        if not secret or len(secret) < 8:
            raise MandateError("Signing secret must be at least 8 characters")
        self._secret = secret.encode("utf-8")
        self.key_id = key_id
        self._consumed_ids: Set[str] = set()
        self._daily_spend_by_subject: Dict[Tuple[str, str], int] = {}

    def issue_mandate(
        self,
        mandate_id: str,
        mandate_type: str,
        subject_did: str,
        merchant_id: str,
        currency: str,
        amount_minor: Optional[int] = None,
        line_items: Optional[Sequence[Mapping[str, Any]]] = None,
        ttl_seconds: int = 300,
        now: Optional[int] = None,
    ) -> SignedMandate:
        """Build and HMAC-SHA256 sign a deterministic UCP cart or intent mandate."""
        if not mandate_id.strip() or not subject_did.strip() or not merchant_id.strip():
            raise MandateError("mandate_id, subject_did, and merchant_id must be non-empty")
        if mandate_type not in ALLOWED_MANDATE_TYPES:
            raise MandateError(f"mandate_type must be one of {sorted(ALLOWED_MANDATE_TYPES)}")
        norm_currency = currency.strip().upper()
        if not ISO_CURRENCY_RE.match(norm_currency):
            raise MandateError(f"Invalid ISO-4217 currency code: {currency!r}")
        if ttl_seconds <= 0:
            raise MandateError("ttl_seconds must be positive")

        items_list = [dict(i) for i in (line_items or [])]
        if line_items is not None:
            computed = compute_line_items_total(items_list)
            if amount_minor is not None and amount_minor != computed:
                raise MandateError(f"amount_minor ({amount_minor}) != line_items sum ({computed})")
            resolved_amount = computed
        elif amount_minor is not None:
            if not isinstance(amount_minor, int) or isinstance(amount_minor, bool) or amount_minor <= 0:
                raise MandateError("amount_minor must be a positive integer")
            resolved_amount = amount_minor
        else:
            raise MandateError("Either line_items or amount_minor must be provided")

        issued_at = int(time.time()) if now is None else int(now)
        payload: Dict[str, Any] = {
            "ucp_version": "1.0",
            "mandate_id": mandate_id,
            "mandate_type": mandate_type,
            "subject_did": subject_did,
            "merchant_id": merchant_id,
            "currency": norm_currency,
            "amount_minor": resolved_amount,
            "line_items": items_list,
            "issued_at": issued_at,
            "expires_at": issued_at + ttl_seconds,
        }
        sig = hmac.new(self._secret, _canonical_json(payload), hashlib.sha256).hexdigest()
        return SignedMandate(payload=payload, signature=sig, key_id=self.key_id)

    def _day_bucket(self, timestamp: int) -> str:
        return time.strftime("%Y-%m-%d", time.gmtime(timestamp))

    def verify_and_consume(
        self,
        mandate: SignedMandate,
        policy: Optional[MandatePolicy] = None,
        now: Optional[int] = None,
    ) -> MandateVerificationResult:
        """Verify HMAC signature, expiry, currency, merchant allowlist, and spend ceilings."""
        cfg = policy or MandatePolicy()
        current_ts = int(time.time()) if now is None else int(now)
        p = mandate.payload
        errors: List[str] = []

        mandate_id = str(p.get("mandate_id", ""))
        mandate_type = str(p.get("mandate_type", ""))
        subject_did = str(p.get("subject_did", ""))
        merchant_id = str(p.get("merchant_id", ""))
        currency = str(p.get("currency", "")).upper()
        amount_minor = p.get("amount_minor", 0)

        expected_sig = hmac.new(self._secret, _canonical_json(p), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_sig, str(mandate.signature)):
            errors.append("HMAC-SHA256 mandate signature mismatch")

        if mandate_id in self._consumed_ids:
            errors.append(f"Mandate '{mandate_id}' has already been consumed")

        if mandate_type not in ALLOWED_MANDATE_TYPES:
            errors.append(f"Invalid mandate_type '{mandate_type}'")

        issued_at = p.get("issued_at")
        expires_at = p.get("expires_at")
        if not isinstance(issued_at, int) or not isinstance(expires_at, int):
            errors.append("Mandate missing integer issued_at/expires_at")
        else:
            if current_ts + cfg.max_clock_skew_seconds < issued_at:
                errors.append("Mandate issued_at is in the future")
            if current_ts > expires_at:
                errors.append(f"Mandate expired at {expires_at} (now={current_ts})")

        if not ISO_CURRENCY_RE.match(currency) or (
            cfg.allowed_currencies and currency not in {c.upper() for c in cfg.allowed_currencies}
        ):
            errors.append(f"Currency '{currency}' is not permitted by policy")

        if cfg.allowed_merchants and merchant_id not in set(cfg.allowed_merchants):
            errors.append(f"Merchant '{merchant_id}' is not in allowed_merchants")

        if not isinstance(amount_minor, int) or isinstance(amount_minor, bool) or amount_minor <= 0:
            errors.append("amount_minor must be a positive integer")
            amount_minor = 0

        items = p.get("line_items", [])
        if mandate_type == "cart" and cfg.require_line_items_for_cart:
            if not isinstance(items, list) or not items:
                errors.append("Cart mandate requires non-empty line_items")
            else:
                try:
                    if compute_line_items_total(items) != amount_minor:
                        errors.append("Cart amount_minor does not reconcile with line_items")
                except MandateError as exc:
                    errors.append(str(exc))

        if amount_minor > cfg.per_tx_limit_minor:
            errors.append(
                f"amount_minor {amount_minor} exceeds per_tx_limit_minor={cfg.per_tx_limit_minor}"
            )

        day_key = (subject_did, self._day_bucket(current_ts))
        spent_today = self._daily_spend_by_subject.get(day_key, 0)
        if spent_today + amount_minor > cfg.daily_limit_minor:
            errors.append(
                f"Daily spend {spent_today + amount_minor} exceeds daily_limit_minor={cfg.daily_limit_minor}"
            )

        authorized = len(errors) == 0
        if authorized:
            self._consumed_ids.add(mandate_id)
            self._daily_spend_by_subject[day_key] = spent_today + amount_minor
            spent_today += amount_minor

        remaining_daily = max(0, cfg.daily_limit_minor - spent_today)
        return MandateVerificationResult(
            authorized=authorized,
            mandate_id=mandate_id,
            mandate_type=mandate_type,
            merchant_id=merchant_id,
            currency=currency,
            amount_minor=amount_minor,
            remaining_daily_minor=remaining_daily,
            errors=tuple(errors),
        )
