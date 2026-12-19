"""HTTP routes of the grounding module (REFERENCE section 9.3).

SERVICE/USER authentication is not enforced yet (no identity middleware); run on localhost only.
"""

from __future__ import annotations

import secrets
from dataclasses import asdict
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, Query, status
from fastapi.responses import JSONResponse

from .facts import FactLedgerRepository
from .interface import (
    CheckoutSnapshotService,
    Merchant,
    MerchantDirectory,
    ProposalService,
    VerificationService,
)
from .schemas import (
    CheckoutNotFoundError,
    CheckoutSnapshotCreateRequest,
    CheckoutSnapshotResponse,
    FactNotFoundError,
    FactResponse,
    GroundingError,
    ProposalCreateRequest,
    ProposalCreateResponse,
    ProposalNotFoundError,
    ProposalResponse,
    ProposalVerifyRequest,
    VerificationNotFoundError,
)
from .service import (
    build_checkout_service,
    build_merchant_directory,
    build_proposal_service,
    build_verification_service,
)

router = APIRouter(prefix="/v1/merchants", tags=["merchants"])
checkouts_router = APIRouter(prefix="/v1/checkouts", tags=["checkouts"])
proposals_router = APIRouter(prefix="/v1/proposals", tags=["proposals"])
facts_router = APIRouter(prefix="/v1/facts", tags=["facts"])


def get_directory() -> MerchantDirectory:
    return build_merchant_directory()


def get_checkout_service() -> CheckoutSnapshotService:
    """Dependency provider for CheckoutSnapshotService (overridden in tests/app setup)."""
    return build_checkout_service()


def get_proposal_service() -> ProposalService:
    """Dependency provider for ProposalService (overridden in tests/app setup)."""
    return build_proposal_service()


def get_verification_service() -> VerificationService:
    """Dependency provider for VerificationService (overridden in tests/app setup)."""
    return build_verification_service()


def get_fact_ledger() -> FactLedgerRepository:
    """Dependency provider for the append-only Grounded Fact Ledger."""
    return FactLedgerRepository()


def get_agent_context() -> Any:
    """Fail-closed agent authentication provider (overridden by gateway/auth setup)."""
    return None


def get_db_session() -> Any:
    """Dependency provider for the database session (overridden in tests/app setup)."""
    return None


def merchant_body(m: Merchant) -> dict[str, Any]:
    body = asdict(m)
    body["payees"] = {
        "card_acquirer_id": body.pop("card_acquirer_id"),
        "upi_vpas": list(body.pop("upi_vpas")),
    }
    body["domains"] = list(m.domains)
    body["categories"] = list(m.categories)
    body["onboarded_at"] = m.onboarded_at.isoformat()
    return body


def _error_response(
    status_code: int,
    code: str,
    message: str,
    request_id: str | None,
    details: dict[str, Any] | None = None,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={
            "error": {
                "code": code,
                "message": message,
                "request_id": request_id or "req_" + secrets.token_hex(13).upper(),
                "details": details or {},
            }
        },
    )


def _respond(merchant: Merchant | None, request_id: str | None) -> JSONResponse:
    if merchant is not None:
        return JSONResponse(status_code=200, content=merchant_body(merchant))
    return _error_response(
        status_code=404,
        code="MERCHANT_NOT_IN_REGISTRY",
        message="No registered merchant matches",
        request_id=request_id,
    )


@router.get("")
async def resolve_merchant(
    domain: Annotated[str, Query(min_length=1, max_length=253)],
    directory: Annotated[MerchantDirectory, Depends(get_directory)],
    x_request_id: Annotated[str | None, Header()] = None,
) -> JSONResponse:
    return _respond(await directory.resolve_domain(domain), x_request_id)


@router.get("/{merchant_id}")
async def get_merchant(
    merchant_id: str,
    directory: Annotated[MerchantDirectory, Depends(get_directory)],
    x_request_id: Annotated[str | None, Header()] = None,
) -> JSONResponse:
    return _respond(await directory.get_merchant(merchant_id), x_request_id)


@checkouts_router.post(
    "/snapshots",
    status_code=status.HTTP_201_CREATED,
    response_model=CheckoutSnapshotResponse,
)
async def create_checkout_snapshot(
    req: CheckoutSnapshotCreateRequest,
    service: Annotated[CheckoutSnapshotService, Depends(get_checkout_service)],
    session: Annotated[Any, Depends(get_db_session)],
    x_request_id: Annotated[str | None, Header()] = None,
) -> CheckoutSnapshotResponse | JSONResponse:
    """Verify and persist a merchant-signed checkout snapshot."""
    try:
        snapshot = await service.store_checkout(
            signed_checkout=req.signed_checkout,
            merchant_id=req.merchant_id,
            transaction_id=req.transaction_id,
            session=session,
        )
        return CheckoutSnapshotResponse.from_domain(snapshot)
    except GroundingError as exc:
        return _error_response(exc.status_code, exc.code, exc.message, x_request_id, exc.details)


@checkouts_router.get(
    "/snapshots/{checkout_id}",
    status_code=status.HTTP_200_OK,
    response_model=CheckoutSnapshotResponse,
)
async def get_checkout_snapshot(
    checkout_id: str,
    service: Annotated[CheckoutSnapshotService, Depends(get_checkout_service)],
    session: Annotated[Any, Depends(get_db_session)],
    x_request_id: Annotated[str | None, Header()] = None,
) -> CheckoutSnapshotResponse | JSONResponse:
    """Retrieve the latest stored snapshot for ``checkout_id``."""
    try:
        snapshot = await service.get_checkout(checkout_id, session=session)
        if snapshot is None:
            raise CheckoutNotFoundError(checkout_id)
        return CheckoutSnapshotResponse.from_domain(snapshot)
    except GroundingError as exc:
        return _error_response(exc.status_code, exc.code, exc.message, x_request_id, exc.details)


@checkouts_router.post(
    "/snapshots/{checkout_id}/refetch",
    status_code=status.HTTP_200_OK,
    response_model=CheckoutSnapshotResponse,
)
async def refetch_checkout_snapshot(
    checkout_id: str,
    service: Annotated[CheckoutSnapshotService, Depends(get_checkout_service)],
    session: Annotated[Any, Depends(get_db_session)],
    x_request_id: Annotated[str | None, Header()] = None,
) -> CheckoutSnapshotResponse | JSONResponse:
    """Fetch a fresh signed checkout from the merchant, verify it, and persist a new snapshot."""
    try:
        snapshot = await service.refetch_checkout(checkout_id, session=session)
        return CheckoutSnapshotResponse.from_domain(snapshot)
    except GroundingError as exc:
        return _error_response(exc.status_code, exc.code, exc.message, x_request_id, exc.details)


@proposals_router.post(
    "",
    status_code=status.HTTP_201_CREATED,
    response_model=ProposalCreateResponse,
)
async def create_proposal(
    req: ProposalCreateRequest,
    service: Annotated[ProposalService, Depends(get_proposal_service)],
    agent: Annotated[Any, Depends(get_agent_context)],
    session: Annotated[Any, Depends(get_db_session)],
    x_request_id: Annotated[str | None, Header()] = None,
) -> ProposalCreateResponse | JSONResponse:
    """Intake and persist a structured purchase proposal (modules/03 section 6.1)."""
    if agent is None or not getattr(agent, "agent_id", None):
        return _error_response(
            401,
            "UNAUTHENTICATED",
            "Authenticated agent context is required",
            x_request_id,
        )
    try:
        proposal = await service.create_proposal(req.to_domain(), agent, session=session)
        return ProposalCreateResponse.from_domain(proposal)
    except GroundingError as exc:
        return _error_response(exc.status_code, exc.code, exc.message, x_request_id, exc.details)


@proposals_router.get(
    "/{proposal_id}",
    status_code=status.HTTP_200_OK,
    response_model=ProposalResponse,
)
async def get_proposal(
    proposal_id: str,
    service: Annotated[ProposalService, Depends(get_proposal_service)],
    session: Annotated[Any, Depends(get_db_session)],
    x_request_id: Annotated[str | None, Header()] = None,
) -> ProposalResponse | JSONResponse:
    """Retrieve a stored proposal by ID."""
    try:
        proposal = await service.get_proposal(proposal_id, session=session)
        if proposal is None:
            raise ProposalNotFoundError(proposal_id)
        return ProposalResponse.from_domain(proposal)
    except GroundingError as exc:
        return _error_response(exc.status_code, exc.code, exc.message, x_request_id, exc.details)


@proposals_router.post("/{proposal_id}/verify", status_code=status.HTTP_200_OK)
async def verify_proposal(
    proposal_id: str,
    service: Annotated[VerificationService, Depends(get_verification_service)],
    session: Annotated[Any, Depends(get_db_session)],
    req: ProposalVerifyRequest | None = None,
    x_request_id: Annotated[str | None, Header()] = None,
) -> JSONResponse:
    """Run claim verification, calculator, selection sanity, and Trust Score."""
    refresh = req.refresh if req is not None else False
    try:
        report = await service.verify(proposal_id, refresh=refresh, session=session)
        return JSONResponse(status_code=200, content=report.to_dict())
    except GroundingError as exc:
        return _error_response(exc.status_code, exc.code, exc.message, x_request_id, exc.details)


@proposals_router.get("/{proposal_id}/verification", status_code=status.HTTP_200_OK)
async def get_latest_verification(
    proposal_id: str,
    service: Annotated[VerificationService, Depends(get_verification_service)],
    session: Annotated[Any, Depends(get_db_session)],
    x_request_id: Annotated[str | None, Header()] = None,
) -> JSONResponse:
    """Retrieve the latest verification report for ``proposal_id``."""
    try:
        report = await service.latest_verification(proposal_id, session=session)
        if report is None:
            raise VerificationNotFoundError(proposal_id)
        return JSONResponse(status_code=200, content=report.to_dict())
    except GroundingError as exc:
        return _error_response(exc.status_code, exc.code, exc.message, x_request_id, exc.details)


@facts_router.get(
    "/{fact_id}",
    status_code=status.HTTP_200_OK,
    response_model=FactResponse,
)
async def get_fact(
    fact_id: str,
    ledger: Annotated[FactLedgerRepository, Depends(get_fact_ledger)],
    session: Annotated[Any, Depends(get_db_session)],
    x_request_id: Annotated[str | None, Header()] = None,
) -> FactResponse | JSONResponse:
    """Retrieve a Grounded Fact Ledger entry by ID (modules/03 section 9)."""
    try:
        fact = await ledger.get(session, fact_id)
        if fact is None:
            raise FactNotFoundError(fact_id)
        return FactResponse.from_domain(fact)
    except GroundingError as exc:
        return _error_response(exc.status_code, exc.code, exc.message, x_request_id, exc.details)
