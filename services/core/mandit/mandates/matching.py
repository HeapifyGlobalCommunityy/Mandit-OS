"""Pure mandate matching engine (modules/01 responsibility R9, sections 7.5 and 7.6).

Zero I/O: spend totals and mandate state are supplied by the caller so policy, grounding, and
unit/property tests can invoke `match()` deterministically.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from .schemas import Constraints, MatchRequest

MATCHER_VERSION = "mandate-match-1.0.0"

MandateStatus = Literal[
    "ACTIVE",
    "EXPIRED",
    "REVOKED",
    "SUPERSEDED",
    "EXHAUSTED",
    "REJECTED",
]


def _rfc3339(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _require_aware(value: datetime, name: str) -> None:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware")


@dataclass(frozen=True)
class MandateState:
    """In-memory mandate state required by `match()`."""

    mandate_id: str
    version: int
    agent_id: str
    agent_key_thumbprint: str
    constraints: Constraints
    not_before: datetime
    expires_at: datetime
    status: MandateStatus = "ACTIVE"

    def __post_init__(self) -> None:
        _require_aware(self.not_before, "not_before")
        _require_aware(self.expires_at, "expires_at")


@dataclass(frozen=True)
class ProposedAction:
    """Normalized proposed purchase action evaluated against a mandate."""

    agent_id: str
    agent_key_thumbprint: str
    merchant_id: str
    domain: str
    categories: tuple[str, ...]
    line_types: tuple[str, ...]
    amount_minor: int
    currency: str
    payment_method: str
    evaluated_at: datetime
    delivery_days: int | None = None
    returns_window_days: int | None = None

    def __post_init__(self) -> None:
        _require_aware(self.evaluated_at, "evaluated_at")
        if self.amount_minor <= 0:
            raise ValueError("amount_minor must be positive")
        if self.delivery_days is not None and self.delivery_days < 0:
            raise ValueError("delivery_days must be non-negative")
        if self.returns_window_days is not None and self.returns_window_days < 0:
            raise ValueError("returns_window_days must be non-negative")

    @classmethod
    def from_request(cls, req: MatchRequest) -> ProposedAction:
        return cls(
            agent_id=req.agent_id,
            agent_key_thumbprint=req.agent_key_thumbprint,
            merchant_id=req.merchant_id,
            domain=req.domain,
            categories=tuple(req.categories),
            line_types=tuple(req.line_types),
            amount_minor=req.amount_minor,
            currency=req.currency,
            payment_method=req.payment_method,
            evaluated_at=req.parse_evaluated_at(),
            delivery_days=req.delivery_days,
            returns_window_days=req.returns_window_days,
        )


@dataclass(frozen=True)
class MatchViolation:
    code: str
    field: str
    expected: Any
    actual: Any

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "field": self.field,
            "expected": self.expected,
            "actual": self.actual,
        }


@dataclass(frozen=True)
class MatchSignal:
    code: str
    field: str | None = None
    threshold_minor: int | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {"code": self.code}
        if self.field is not None:
            data["field"] = self.field
        if self.threshold_minor is not None:
            data["threshold_minor"] = self.threshold_minor
        return data


@dataclass(frozen=True)
class MatchResult:
    mandate_id: str
    mandate_version: int
    satisfied: bool
    violations: tuple[MatchViolation, ...]
    signals: tuple[MatchSignal, ...]
    remaining_minor: int
    matcher_version: str = MATCHER_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "mandate_id": self.mandate_id,
            "mandate_version": self.mandate_version,
            "satisfied": self.satisfied,
            "violations": [v.to_dict() for v in self.violations],
            "signals": [s.to_dict() for s in self.signals],
            "remaining_minor": self.remaining_minor,
            "matcher_version": self.matcher_version,
        }


def match(
    mandate: MandateState,
    action: ProposedAction,
    spent_minor: int,
    txn_count: int,
) -> MatchResult:
    """Evaluate `action` against `mandate` and collect every violation and signal.

    Pure function (no I/O). Fails closed on negative spend/count inputs.
    """
    if spent_minor < 0:
        raise ValueError("spent_minor must be non-negative")
    if txn_count < 0:
        raise ValueError("txn_count must be non-negative")

    violations: list[MatchViolation] = []
    signals: list[MatchSignal] = []

    if mandate.status != "ACTIVE":
        violations.append(
            MatchViolation(
                code=f"MANDATE_{mandate.status}",
                field="status",
                expected="ACTIVE",
                actual=mandate.status,
            )
        )

    if action.evaluated_at >= mandate.expires_at:
        if mandate.status != "EXPIRED":
            violations.append(
                MatchViolation(
                    code="MANDATE_EXPIRED",
                    field="expires_at",
                    expected=f"< {_rfc3339(mandate.expires_at)}",
                    actual=_rfc3339(action.evaluated_at),
                )
            )
    elif action.evaluated_at < mandate.not_before:
        violations.append(
            MatchViolation(
                code="MANDATE_NOT_YET_VALID",
                field="not_before",
                expected=f">= {_rfc3339(mandate.not_before)}",
                actual=_rfc3339(action.evaluated_at),
            )
        )

    if action.agent_id != mandate.agent_id:
        violations.append(
            MatchViolation(
                code="AGENT_NOT_BOUND_TO_MANDATE",
                field="agent_id",
                expected=mandate.agent_id,
                actual=action.agent_id,
            )
        )
    elif action.agent_key_thumbprint != mandate.agent_key_thumbprint:
        violations.append(
            MatchViolation(
                code="AGENT_NOT_BOUND_TO_MANDATE",
                field="agent_key_thumbprint",
                expected=mandate.agent_key_thumbprint,
                actual=action.agent_key_thumbprint,
            )
        )

    c = mandate.constraints

    if action.merchant_id not in c.allowed_merchants:
        violations.append(
            MatchViolation(
                code="MERCHANT_NOT_ALLOWED",
                field="merchant_id",
                expected=list(c.allowed_merchants),
                actual=action.merchant_id,
            )
        )

    allowed_domains_lower = {d.lower() for d in c.allowed_domains}
    if action.domain.lower() not in allowed_domains_lower:
        violations.append(
            MatchViolation(
                code="DOMAIN_NOT_ALLOWED",
                field="domain",
                expected=list(c.allowed_domains),
                actual=action.domain,
            )
        )

    if action.currency != c.currency:
        violations.append(
            MatchViolation(
                code="CURRENCY_MISMATCH",
                field="currency",
                expected=c.currency,
                actual=action.currency,
            )
        )

    if action.amount_minor > c.max_amount_per_txn_minor:
        violations.append(
            MatchViolation(
                code="OVER_TXN_CAP",
                field="amount_minor",
                expected=c.max_amount_per_txn_minor,
                actual=action.amount_minor,
            )
        )

    if spent_minor + action.amount_minor > c.max_amount_total_minor:
        violations.append(
            MatchViolation(
                code="OVER_TOTAL_CAP",
                field="amount_minor",
                expected=c.max_amount_total_minor,
                actual=spent_minor + action.amount_minor,
            )
        )

    if txn_count + 1 > c.max_txn_count:
        violations.append(
            MatchViolation(
                code="TXN_COUNT_EXCEEDED",
                field="txn_count",
                expected=c.max_txn_count,
                actual=txn_count + 1,
            )
        )

    forbidden_found = sorted(set(action.line_types) & set(c.forbidden_line_types))
    if forbidden_found:
        violations.append(
            MatchViolation(
                code="FORBIDDEN_LINE_TYPE",
                field="line_types",
                expected=f"not in {list(c.forbidden_line_types)}",
                actual=forbidden_found,
            )
        )

    if not action.categories or not set(action.categories) <= set(c.allowed_categories):
        violations.append(
            MatchViolation(
                code="CATEGORY_NOT_ALLOWED",
                field="categories",
                expected=list(c.allowed_categories),
                actual=list(action.categories),
            )
        )

    if action.payment_method not in c.payment_methods:
        violations.append(
            MatchViolation(
                code="PAYMENT_METHOD_NOT_ALLOWED",
                field="payment_method",
                expected=list(c.payment_methods),
                actual=action.payment_method,
            )
        )

    if c.max_delivery_days is not None:
        if action.delivery_days is None:
            signals.append(MatchSignal(code="DELIVERY_UNVERIFIED", field="delivery_days"))
        elif action.delivery_days > c.max_delivery_days:
            violations.append(
                MatchViolation(
                    code="DELIVERY_REQUIREMENT_UNMET",
                    field="delivery_days",
                    expected=c.max_delivery_days,
                    actual=action.delivery_days,
                )
            )

    if c.require_refund_policy:
        if action.returns_window_days is None:
            signals.append(MatchSignal(code="RETURNS_UNVERIFIED", field="returns_window_days"))
        elif action.returns_window_days < c.min_returns_window_days:
            violations.append(
                MatchViolation(
                    code="RETURNS_REQUIREMENT_UNMET",
                    field="returns_window_days",
                    expected=c.min_returns_window_days,
                    actual=action.returns_window_days,
                )
            )

    if action.amount_minor >= c.approval_threshold_minor:
        signals.append(
            MatchSignal(
                code="ABOVE_APPROVAL_THRESHOLD",
                threshold_minor=c.approval_threshold_minor,
            )
        )

    return MatchResult(
        mandate_id=mandate.mandate_id,
        mandate_version=mandate.version,
        satisfied=not violations,
        violations=tuple(violations),
        signals=tuple(signals),
        remaining_minor=max(0, c.max_amount_total_minor - spent_minor),
        matcher_version=MATCHER_VERSION,
    )
