"""Trust Score computation (modules/03 section 8, REFERENCE section 11.3)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

import yaml

from mandit.common import events
from mandit.grounding.claims import ClaimRecord
from mandit.grounding.models import now_utc

DEFAULT_TRUST_CONFIG_PATH = Path(__file__).with_name("config") / "trust-1.0.0.yaml"

TrustBand = Literal["ALLOW", "STEP_UP", "RETRIEVE_MORE", "BLOCK"]


@dataclass(frozen=True)
class TrustConfig:
    """Versioned Trust Score configuration loaded from ``trust-1.0.0.yaml``."""

    version: str
    weights: dict[str, float]
    claim_weights: dict[str, int]
    source_reliability: dict[str, float]
    freshness_full_seconds: int
    freshness_zero_seconds: int
    injection_factors: dict[str, float]
    allow_min: float
    step_up_min: float
    retrieve_more_min: float


@lru_cache(maxsize=4)
def load_trust_config(path: Path = DEFAULT_TRUST_CONFIG_PATH) -> TrustConfig:
    """Load and validate a versioned Trust Score configuration file."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    weights = {k: float(v) for k, v in raw["weights"].items()}
    total_w = sum(weights.values())
    if abs(total_w - 1.0) > 1e-6:
        raise ValueError(f"Trust weights must sum to 1.0, got {total_w}")
    freshness = raw["freshness"]
    bands = raw["bands"]
    return TrustConfig(
        version=str(raw["trust_model_version"]),
        weights=weights,
        claim_weights={k: int(v) for k, v in raw["claim_weights"].items()},
        source_reliability={k: float(v) for k, v in raw["source_reliability"].items()},
        freshness_full_seconds=int(freshness["full_seconds"]),
        freshness_zero_seconds=int(freshness["zero_seconds"]),
        injection_factors={k: float(v) for k, v in raw["injection_factors"].items()},
        allow_min=float(bands["allow_min"]),
        step_up_min=float(bands["step_up_min"]),
        retrieve_more_min=float(bands["retrieve_more_min"]),
    )


@dataclass(frozen=True)
class TrustScoreResult:
    """Trust Score output matching ``policy.schemas.TrustResult``."""

    score: float
    band: TrustBand
    components: dict[str, float]
    weights: dict[str, float]
    trust_model_version: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "components": dict(self.components),
            "weights": dict(self.weights),
            "score": self.score,
            "band": self.band,
            "trust_model_version": self.trust_model_version,
        }


def _source_reliability_score(claim: ClaimRecord, cfg: TrustConfig) -> float:
    if claim.source_type in ("REGULATOR_REGISTRY", "USER_INSTRUCTION"):
        return cfg.source_reliability.get(claim.source_type, 1.0)
    if claim.source_type == "MERCHANT_API":
        key = "MERCHANT_API_SIGNED" if claim.source_signed else "MERCHANT_API_UNSIGNED"
        return cfg.source_reliability.get(key, 0.7)
    if claim.source_type == "WEB_PAGE":
        return cfg.source_reliability.get("WEB_PAGE", 0.3)
    return 0.7 if claim.source_signed else 0.3


def _band_for_score(score: float, cfg: TrustConfig) -> TrustBand:
    if score >= cfg.allow_min:
        return "ALLOW"
    if score >= cfg.step_up_min:
        return "STEP_UP"
    if score >= cfg.retrieve_more_min:
        return "RETRIEVE_MORE"
    return "BLOCK"


def compute_trust_score(
    *,
    claims: list[ClaimRecord],
    site_risk_score: float,
    max_injection_severity: str,
    price_contradiction: bool = False,
    now: datetime | None = None,
    config: TrustConfig | None = None,
) -> TrustScoreResult:
    """Compute advisory Trust Score G, C, S, R, P per modules/03 section 8."""
    cfg = config or load_trust_config()
    eval_now = now or now_utc()
    scored_claims = [c for c in claims if c.criticality != "INFORMATIONAL"]

    if not scored_claims:
        g_val, c_val, s_val, r_val = 0.0, 0.0, 0.0, 0.0
    else:
        total_weight = 0
        verified_weight = 0
        confidence_weight = 0.0
        reliabilities: list[float] = []
        max_age_seconds = 0.0

        for clm in scored_claims:
            w = cfg.claim_weights.get(clm.criticality, 1)
            total_weight += w
            if clm.status == "VERIFIED":
                verified_weight += w
            confidence_weight += w * float(clm.confidence)
            reliabilities.append(_source_reliability_score(clm, cfg))
            if clm.observed_at is not None:
                obs = (
                    clm.observed_at
                    if clm.observed_at.tzinfo
                    else clm.observed_at.replace(tzinfo=UTC)
                )
                age = max(0.0, (eval_now - obs).total_seconds())
                if age > max_age_seconds:
                    max_age_seconds = age

        g_val = verified_weight / total_weight if total_weight > 0 else 0.0
        c_val = confidence_weight / total_weight if total_weight > 0 else 0.0
        s_val = sum(reliabilities) / len(reliabilities) if reliabilities else 0.0

        if price_contradiction:
            r_val = 0.0
        elif max_age_seconds <= cfg.freshness_full_seconds:
            r_val = 1.0
        elif max_age_seconds >= cfg.freshness_zero_seconds:
            r_val = 0.0
        else:
            span = float(cfg.freshness_zero_seconds - cfg.freshness_full_seconds)
            r_val = (cfg.freshness_zero_seconds - max_age_seconds) / span

    clamped_risk = min(1.0, max(0.0, float(site_risk_score)))
    inj_factor = cfg.injection_factors.get(str(max_injection_severity).upper(), 0.2)
    p_val = min(1.0, max(0.0, (1.0 - clamped_risk) * inj_factor))

    components = {
        "G": round(g_val, 3),
        "C": round(c_val, 3),
        "S": round(s_val, 3),
        "R": round(r_val, 3),
        "P": round(p_val, 3),
    }
    raw_score = (
        cfg.weights["G"] * g_val
        + cfg.weights["C"] * c_val
        + cfg.weights["S"] * s_val
        + cfg.weights["R"] * r_val
        + cfg.weights["P"] * p_val
    )
    score = round(min(1.0, max(0.0, raw_score)), 3)
    band = _band_for_score(score, cfg)

    return TrustScoreResult(
        score=score,
        band=band,
        components=components,
        weights=dict(cfg.weights),
        trust_model_version=cfg.version,
    )


async def emit_trust_score_event(
    session: Any,
    *,
    transaction_id: str,
    proposal_id: str,
    verification_id: str,
    trust: TrustScoreResult,
) -> None:
    """Emit ``TRUST_SCORE_COMPUTED`` matching ``schemas/events/TRUST_SCORE_COMPUTED.v1.json``."""
    await events.emit(
        session,
        transaction_id=transaction_id,
        event_type="TRUST_SCORE_COMPUTED",
        producer="grounding",
        actor={"type": "SERVICE", "id": "grounding"},
        refs={"proposal_id": proposal_id, "verification_id": verification_id},
        payload=trust.to_dict(),
    )
