"""A demo bank: one current account per lane, so the audience sees whose money moved where."""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

OPENING_BALANCE = 25000000  # ₹2,50,000


@dataclass
class Txn:
    txn_id: str
    rail: str  # CARD or UPI
    payee: str
    amount_minor: int
    reference: str
    merchant_id: str | None
    lines: list[dict[str, Any]]
    authorised_by: str  # "agent (saved card)", "agent (UPI)", "Mandit token ptok_..."
    at: str

    def as_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass
class Account:
    owner: str
    balance_minor: int = OPENING_BALANCE
    txns: list[Txn] = field(default_factory=list)

    def debit(
        self,
        rail: str,
        payee: str,
        amount: int,
        reference: str,
        authorised_by: str,
        merchant_id: str | None = None,
        lines: list[dict[str, Any]] | None = None,
    ) -> Txn:
        if amount <= 0:
            raise ValueError("amount must be positive")
        if amount > self.balance_minor:
            raise ValueError("insufficient funds")
        self.balance_minor -= amount
        t = Txn(
            txn_id="bt_" + secrets.token_hex(5),
            rail=rail,
            payee=payee,
            amount_minor=amount,
            reference=reference,
            merchant_id=merchant_id,
            lines=lines or [],
            authorised_by=authorised_by,
            at=datetime.now(UTC).isoformat(timespec="seconds"),
        )
        self.txns.append(t)
        return t

    def as_dict(self) -> dict[str, Any]:
        return {
            "owner": self.owner,
            "balance_minor": self.balance_minor,
            "opening_minor": OPENING_BALANCE,
            "txns": [t.as_dict() for t in self.txns],
        }
