"""Deterministic template-based explanation generator for Team 5 (`INV-10`).

Generates human-readable explanations strictly from immutable ledger events,
rule hits, and verified snapshots using `templates/explain-1.0.0.yaml`.
Never calls LLMs, never echoes untrusted agent text, and redacts sensitive fields.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy import select

from mandit.common import events
from mandit.evidence.models import TransactionModel
from mandit.evidence.schemas import Explanation, LedgerEventEnvelope
from mandit.evidence.service import (
    _maybe_await,
    chain,
    load_snapshot,
)

DEFAULT_TEMPLATE_VERSION = "explain-1.0.0"
_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"

_SENSITIVE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"Bearer\s+[A-Za-z0-9._-]+", re.IGNORECASE),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]*)?"),
    re.compile(r"\b(?:ptok|kya|akey|ukey)_[A-Za-z0-9_-]{6,}\b"),
    re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"),
    re.compile(r"\b(?:\d[ -]?){13,19}\b"),
    re.compile(r"\b[A-Za-z0-9+/_-]{48,}\b"),
)

_CURRENCY_PREFIXES: dict[str, str] = {
    "INR": "₹",
    "USD": "$",
    "GBP": "£",
}


class TemplateCatalogError(RuntimeError):
    """Raised when the explanation template file is missing or malformed."""


def _group_en_in(whole: int) -> str:
    s = str(whole)
    if len(s) <= 3:
        return s
    last3 = s[-3:]
    rest = s[:-3]
    groups: list[str] = []
    while len(rest) > 2:
        groups.append(rest[-2:])
        rest = rest[:-2]
    if rest:
        groups.append(rest)
    groups.reverse()
    return f"{','.join(groups)},{last3}"


def format_minor(amount_minor: int, currency: str = "INR", locale: str = "en-IN") -> str:
    """Format an integer minor-unit amount deterministically without floating-point arithmetic."""
    if isinstance(amount_minor, bool) or not isinstance(amount_minor, int):
        raise ValueError("amount_minor must be an integer")

    cur = (currency or "INR").upper()
    sign = "-" if amount_minor < 0 else ""
    whole, frac = divmod(abs(amount_minor), 100)

    if cur == "INR" and locale.lower().startswith("en-in"):
        grouped = _group_en_in(whole)
    else:
        grouped = f"{whole:,}"

    decimals = f".{frac:02d}" if frac != 0 else ""
    prefix = _CURRENCY_PREFIXES.get(cur, f"{cur} ")
    return f"{sign}{prefix}{grouped}{decimals}"


def sanitize_text(value: str, *, max_length: int = 160) -> str:
    """Redact credentials, tokens, emails, card numbers, and collapse whitespace."""
    cleaned = " ".join(value.split())
    for pat in _SENSITIVE_PATTERNS:
        cleaned = pat.sub("[REDACTED]", cleaned)
    if len(cleaned) > max_length:
        cleaned = cleaned[: max_length - 3] + "..."
    return cleaned


@lru_cache(maxsize=4)
def load_template_catalog(template_version: str = DEFAULT_TEMPLATE_VERSION) -> dict[str, Any]:
    """Load and cache an explanation YAML template catalog from `evidence/templates/`."""
    path = _TEMPLATES_DIR / f"{template_version}.yaml"
    if not path.is_file():
        raise TemplateCatalogError(f"Explanation template catalog not found: {path}")
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("codes"), dict):
        raise TemplateCatalogError(f"Invalid explanation template catalog: {path}")
    return data


def _extract_trusted_context(snapshot_body: Mapping[str, Any] | None) -> dict[str, Any]:
    ctx: dict[str, Any] = {}
    if not isinstance(snapshot_body, Mapping):
        return ctx

    ver = snapshot_body.get("verification")
    if isinstance(ver, Mapping):
        co = ver.get("checkout")
        if isinstance(co, Mapping):
            cur = co.get("currency")
            amt = co.get("amount_minor")
            if isinstance(cur, str) and cur:
                ctx["checkout_currency"] = cur
            if isinstance(amt, int) and not isinstance(amt, bool):
                ctx["checkout_amount_minor"] = amt
            mid = co.get("merchant_id")
            if isinstance(mid, str) and mid:
                ctx["merchant_id"] = mid
            dom = co.get("merchant_domain")
            if isinstance(dom, str) and dom:
                ctx["domain"] = dom

        calc = ver.get("calculation")
        if isinstance(calc, Mapping):
            cur = ctx.get("checkout_currency", "INR")
            comp = calc.get("computed_total_minor")
            merch = calc.get("merchant_total_minor")
            if isinstance(comp, int) and not isinstance(comp, bool):
                ctx["computed_amount"] = format_minor(comp, str(cur))
            if isinstance(merch, int) and not isinstance(merch, bool):
                ctx["merchant_amount"] = format_minor(merch, str(cur))

        sel = ver.get("selection")
        if isinstance(sel, Mapping):
            diff = sel.get("difference_minor")
            if isinstance(diff, int) and not isinstance(diff, bool):
                ctx["difference_minor"] = diff

    mandate = snapshot_body.get("mandate")
    if isinstance(mandate, Mapping):
        constraints = mandate.get("constraints")
        if isinstance(constraints, Mapping):
            m_cur = constraints.get("currency")
            if isinstance(m_cur, str) and m_cur:
                ctx["mandate_currency"] = m_cur
            for field in (
                "max_amount_per_txn_minor",
                "max_amount_total_minor",
                "approval_threshold_minor",
            ):
                val = constraints.get(field)
                if isinstance(val, int) and not isinstance(val, bool):
                    ctx[field] = val

    return ctx


def _build_render_params(
    detail: Mapping[str, Any] | None,
    trusted_ctx: Mapping[str, Any],
) -> dict[str, str]:
    params: dict[str, str] = {}
    currency = str(
        (detail.get("currency") if isinstance(detail, Mapping) else None)
        or trusted_ctx.get("checkout_currency")
        or trusted_ctx.get("mandate_currency")
        or "INR"
    )

    amt_minor = (
        detail.get("amount_minor")
        if isinstance(detail, Mapping) and isinstance(detail.get("amount_minor"), int)
        else trusted_ctx.get("checkout_amount_minor")
    )
    if isinstance(amt_minor, int) and not isinstance(amt_minor, bool):
        params["amount"] = format_minor(amt_minor, currency)

    cap_minor: Any = None
    if isinstance(detail, Mapping):
        cap_minor = detail.get("cap_minor") or detail.get("max_amount_per_txn_minor")
    if not isinstance(cap_minor, int) or isinstance(cap_minor, bool):
        cap_minor = trusted_ctx.get("max_amount_per_txn_minor")
    if isinstance(cap_minor, int) and not isinstance(cap_minor, bool) and cap_minor > 0:
        params["cap"] = format_minor(
            cap_minor, str(trusted_ctx.get("mandate_currency") or currency)
        )

    thr_minor = (
        detail.get("threshold_minor")
        if isinstance(detail, Mapping) and isinstance(detail.get("threshold_minor"), int)
        else trusted_ctx.get("approval_threshold_minor")
    )
    if isinstance(thr_minor, int) and not isinstance(thr_minor, bool) and thr_minor > 0:
        params["threshold"] = format_minor(
            thr_minor, str(trusted_ctx.get("mandate_currency") or currency)
        )

    diff_minor = (
        detail.get("difference_minor")
        if isinstance(detail, Mapping) and isinstance(detail.get("difference_minor"), int)
        else trusted_ctx.get("difference_minor")
    )
    if isinstance(diff_minor, int) and not isinstance(diff_minor, bool) and diff_minor > 0:
        params["difference"] = format_minor(diff_minor, currency)

    for key in ("checkout_currency", "mandate_currency", "computed_amount", "merchant_amount"):
        if key in trusted_ctx and isinstance(trusted_ctx[key], str):
            params[key] = sanitize_text(trusted_ctx[key], max_length=64)

    merchant_label = None
    if isinstance(detail, Mapping):
        merchant_label = detail.get("merchant_name") or detail.get("merchant_id")
    if not isinstance(merchant_label, str) or not merchant_label.strip():
        merchant_label = trusted_ctx.get("merchant_id")
    if isinstance(merchant_label, str) and merchant_label.strip():
        params["merchant_label"] = sanitize_text(merchant_label, max_length=80)

    domain = (
        detail.get("domain")
        if isinstance(detail, Mapping) and isinstance(detail.get("domain"), str)
        else trusted_ctx.get("domain")
    )
    if isinstance(domain, str) and domain.strip():
        params["domain"] = sanitize_text(domain, max_length=80)

    if isinstance(detail, Mapping) and detail.get("score") is not None:
        try:
            score_num = float(detail["score"])
            params["score"] = f"{score_num:.2f}"
        except (TypeError, ValueError):
            pass

    return params


def _render_code(
    code: str,
    catalog: Mapping[str, Any],
    params: Mapping[str, str],
) -> str:
    codes_map = catalog["codes"]
    entry = codes_map.get(code)
    if isinstance(entry, Mapping):
        detailed = entry.get("detailed")
        if isinstance(detailed, str):
            try:
                return sanitize_text(detailed.format_map(params), max_length=240)
            except KeyError:
                pass
        sentence = entry.get("sentence")
        if isinstance(sentence, str):
            return sanitize_text(sentence, max_length=240)

    fallback = catalog.get("fallback_unknown_code")
    raw_tmpl = fallback.get("sentence") if isinstance(fallback, Mapping) else None
    tmpl = raw_tmpl if isinstance(raw_tmpl, str) else "Policy check recorded reason code {code}."
    safe_code = sanitize_text(code, max_length=64)
    return sanitize_text(tmpl.format(code=safe_code), max_length=240)


def _append_unique(items: list[str], value: str) -> None:
    if value and value not in items:
        items.append(value)


def _source_ref(ev: LedgerEventEnvelope) -> dict[str, str]:
    return {
        "event_id": ev.event_id,
        "event_type": ev.event_type,
        "seq": str(ev.seq),
    }


async def explain(
    session: Any,
    transaction_id: str,
    *,
    template_version: str = DEFAULT_TEMPLATE_VERSION,
    emit_event: bool = True,
    actor: dict[str, str] | None = None,
) -> Explanation:
    """Generate a deterministic, template-driven, redacted `Explanation` from ledger evidence.

    Reads recorded events via `chain()` and any referenced `decision_inputs` snapshot via
    `load_snapshot()` (failing closed if tampered). Emits `EXPLANATION_GENERATED` when a
    `decision_id` is recorded on the chain and `emit_event` is True.
    """
    if not transaction_id or not transaction_id.strip():
        raise ValueError("transaction_id must be a non-empty string")

    catalog = load_template_catalog(template_version)
    events_chain = await chain(session, transaction_id)

    if not events_chain:
        txn_res = await _maybe_await(
            session.execute(
                select(TransactionModel)
                .where(TransactionModel.transaction_id == transaction_id)
                .execution_options(populate_existing=True)
            )
        )
        txn_row = txn_res.scalar_one_or_none()
        if txn_row is None:
            from mandit.evidence.service import TransactionNotFoundError

            raise TransactionNotFoundError(transaction_id)

        headlines = catalog.get("headlines", {})
        headline = str(headlines.get("PENDING", "Transaction in progress."))
        return Explanation(
            transaction_id=transaction_id,
            outcome="PENDING",
            headline=headline,
            body=["No decision or outcome events have been recorded yet."],
            footer=None,
            template_version=template_version,
            sources=[],
        )

    latest_decision: LedgerEventEnvelope | None = None
    checkout_events: list[LedgerEventEnvelope] = []
    payment_events: list[LedgerEventEnvelope] = []
    token_events: list[LedgerEventEnvelope] = []
    confirmation_events: list[LedgerEventEnvelope] = []
    safety_or_tool_events: list[LedgerEventEnvelope] = []
    abstention_events: list[LedgerEventEnvelope] = []
    closed_event: LedgerEventEnvelope | None = None
    token_issued = False

    for ev in events_chain:
        et = ev.event_type
        if et == "DECISION_MADE":
            latest_decision = ev
        elif et in {"CHECKOUT_SNAPSHOT", "CHECKOUT_SIGNATURE_INVALID"}:
            checkout_events.append(ev)
        elif et == "ABSTENTION_RAISED":
            abstention_events.append(ev)
        elif et in {"TOOL_CALL_DENIED", "INCIDENT_LOGGED"}:
            safety_or_tool_events.append(ev)
        elif et.startswith("CONFIRMATION_"):
            confirmation_events.append(ev)
        elif et.startswith("TOKEN_"):
            token_events.append(ev)
            if et == "TOKEN_ISSUED":
                token_issued = True
        elif et in {"PAYMENT_CREATED", "PAYMENT_RESULT"}:
            payment_events.append(ev)
        elif et == "TRANSACTION_CLOSED":
            closed_event = ev

    trusted_ctx: dict[str, Any] = {}
    if latest_decision is not None:
        snap_id = latest_decision.payload.get("inputs_snapshot_id")
        if isinstance(snap_id, str) and snap_id:
            snap = await load_snapshot(session, snap_id)
            trusted_ctx = _extract_trusted_context(snap.body)

    if "checkout_amount_minor" not in trusted_ctx:
        for co_ev in checkout_events:
            amt = co_ev.payload.get("total_minor")
            cur = co_ev.payload.get("currency")
            mid = co_ev.refs.get("merchant_id")
            if isinstance(amt, int) and not isinstance(amt, bool):
                trusted_ctx["checkout_amount_minor"] = amt
            if isinstance(cur, str) and cur:
                trusted_ctx["checkout_currency"] = cur
            if isinstance(mid, str) and mid:
                trusted_ctx["merchant_id"] = mid

    outcome = "PENDING"
    body: list[str] = []
    codes_used: list[str] = []
    sources: list[dict[str, str]] = []
    source_ids_seen: set[str] = set()

    def _cite(ev: LedgerEventEnvelope) -> None:
        if ev.event_id not in source_ids_seen:
            source_ids_seen.add(ev.event_id)
            sources.append(_source_ref(ev))

    decision_id: str | None = None
    if latest_decision is not None:
        _cite(latest_decision)
        decision_id = latest_decision.refs.get("decision_id")
        raw_outcome = str(latest_decision.payload.get("outcome", "BLOCK")).upper()
        outcome = "BLOCK" if raw_outcome == "DENY" else raw_outcome
        rules_fired = latest_decision.payload.get("rules_fired", [])
        if isinstance(rules_fired, list):
            for hit in rules_fired:
                if not isinstance(hit, Mapping):
                    continue
                code = str(hit.get("code", "")).strip()
                if not code:
                    continue
                detail = hit.get("detail") if isinstance(hit.get("detail"), Mapping) else None
                params = _build_render_params(detail, trusted_ctx)
                _append_unique(codes_used, code)
                _append_unique(body, _render_code(code, catalog, params))

        if outcome == "ALLOW" and not body:
            amt = trusted_ctx.get("checkout_amount_minor")
            cur = str(trusted_ctx.get("checkout_currency") or "INR")
            if isinstance(amt, int) and not isinstance(amt, bool):
                formatted_amt = format_minor(amt, cur)
                _append_unique(
                    body,
                    f"All policy gates passed for {formatted_amt} {cur}.",
                )
            else:
                _append_unique(body, "All policy gates and verification checks passed.")
        elif outcome in {"RETRIEVE_MORE", "ABSTAIN"} and not body:
            _append_unique(
                body,
                "Additional grounded evidence is required before this purchase can be approved.",
            )

    for ev in abstention_events:
        _cite(ev)
        reason = ev.payload.get("code") or ev.payload.get("reason_code")
        if isinstance(reason, str) and reason.strip():
            code = reason.strip()
            _append_unique(codes_used, code)
            _append_unique(
                body, _render_code(code, catalog, _build_render_params(None, trusted_ctx))
            )

    for ev in safety_or_tool_events:
        _cite(ev)
        code_raw = ev.payload.get("code")
        if isinstance(code_raw, str) and code_raw.strip():
            code = code_raw.strip()
            _append_unique(codes_used, code)
            _append_unique(
                body, _render_code(code, catalog, _build_render_params(None, trusted_ctx))
            )
        if latest_decision is None and ev.event_type == "TOOL_CALL_DENIED":
            outcome = "BLOCK"

    for ev in confirmation_events:
        _cite(ev)
        if ev.event_type == "CONFIRMATION_REJECTED":
            outcome = "BLOCK"
            _append_unique(codes_used, "CONFIRMATION_REJECTED")
            _append_unique(
                body,
                _render_code(
                    "CONFIRMATION_REJECTED", catalog, _build_render_params(None, trusted_ctx)
                ),
            )
        elif ev.event_type == "CONFIRMATION_EXPIRED":
            _append_unique(codes_used, "CONFIRMATION_EXPIRED")
            _append_unique(
                body,
                _render_code(
                    "CONFIRMATION_EXPIRED", catalog, _build_render_params(None, trusted_ctx)
                ),
            )
        elif ev.event_type == "CONFIRMATION_INVALIDATED":
            _append_unique(codes_used, "CONFIRMATION_PROPOSAL_CHANGED")
            _append_unique(
                body,
                _render_code(
                    "CONFIRMATION_PROPOSAL_CHANGED",
                    catalog,
                    _build_render_params(None, trusted_ctx),
                ),
            )

    for ev in token_events:
        if ev.event_type == "TOKEN_ISSUE_REFUSED":
            _cite(ev)
            outcome = "BLOCK"
            cause = ev.payload.get("code")
            code = (
                cause.strip() if isinstance(cause, str) and cause.strip() else "TOKEN_ISSUE_REFUSED"
            )
            _append_unique(codes_used, code)
            _append_unique(
                body, _render_code(code, catalog, _build_render_params(None, trusted_ctx))
            )
        elif ev.event_type == "TOKEN_REDEMPTION_REJECTED":
            _cite(ev)
            outcome = "BLOCK"
            cause = ev.payload.get("code")
            code = (
                cause.strip()
                if isinstance(cause, str) and cause.strip()
                else "TOKEN_CHECKOUT_MISMATCH"
            )
            _append_unique(codes_used, code)
            _append_unique(
                body, _render_code(code, catalog, _build_render_params(None, trusted_ctx))
            )
        elif ev.event_type == "TOKEN_REVOKED":
            _cite(ev)
            _append_unique(codes_used, "TOKEN_REVOKED")
            _append_unique(
                body,
                _render_code("TOKEN_REVOKED", catalog, _build_render_params(None, trusted_ctx)),
            )

    for ev in payment_events:
        if ev.event_type == "PAYMENT_RESULT":
            _cite(ev)
            pay_status = str(ev.payload.get("status", "")).upper()
            failure_code = ev.payload.get("failure_code")
            if pay_status in {"FAILED", "DECLINED"} or (
                isinstance(failure_code, str) and failure_code.strip()
            ):
                if outcome == "ALLOW":
                    outcome = "FAILED"
                code = (
                    failure_code.strip()
                    if isinstance(failure_code, str) and failure_code.strip()
                    else "PSP_DECLINED"
                )
                _append_unique(codes_used, code)
                _append_unique(
                    body, _render_code(code, catalog, _build_render_params(None, trusted_ctx))
                )
            elif pay_status in {"SUCCEEDED", "CAPTURED", "PAID"}:
                _append_unique(body, "Payment was completed by the provider.")

    if closed_event is not None:
        _cite(closed_event)
        closed_status = str(closed_event.payload.get("status", "")).upper()
        if latest_decision is None and closed_status:
            outcome = closed_status

    if not body:
        if outcome == "BLOCK":
            _append_unique(body, "The transaction was blocked by policy or safety controls.")
        elif outcome == "STEP_UP":
            _append_unique(body, "User confirmation is required to proceed.")
        elif outcome == "FAILED":
            _append_unique(body, "The transaction failed prior to completion.")
        else:
            _append_unique(body, f"Transaction state recorded as {outcome}.")

    if not sources:
        _cite(events_chain[-1])

    headlines = catalog.get("headlines", {})
    headline = str(headlines.get(outcome, f"Transaction status: {outcome}."))

    footers = catalog.get("footers", {})
    footer: str | None = None
    if outcome in {"BLOCK", "DENY"} and not token_issued:
        footer = str(footers.get("BLOCK_NO_TOKEN", "No payment token was issued."))

    if emit_event and isinstance(decision_id, str) and decision_id:
        resolved_actor = dict(actor) if actor is not None else {"type": "SERVICE", "id": "evidence"}
        await events.emit(
            session,
            transaction_id=transaction_id,
            event_type="EXPLANATION_GENERATED",
            producer="evidence",
            actor=resolved_actor,
            refs={"decision_id": decision_id},
            payload={
                "template_version": template_version,
                "codes": codes_used,
                "outcome": outcome,
            },
        )

    return Explanation(
        transaction_id=transaction_id,
        outcome=outcome,
        headline=headline,
        body=body,
        footer=footer,
        template_version=template_version,
        sources=sources,
    )
