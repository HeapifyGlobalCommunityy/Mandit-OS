"""HTTP routes of the grounding module (REFERENCE section 9.3).

SERVICE/USER authentication is not enforced yet (no identity middleware); run on localhost only.
"""

from __future__ import annotations

import secrets
from dataclasses import asdict
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, Query, status
from fastapi.responses import JSONResponse

from .interface import CheckoutSnapshotService, Merchant, MerchantDirectory
from .schemas import (
    CheckoutNotFoundError,
    CheckoutSnapshotCreateRequest,
    CheckoutSnapshotResponse,
    GroundingError,
)
from .service import build_checkout_service, build_merchant_directory

router = APIRouter(prefix="/v1/merchants", tags=["merchants"])
checkouts_router = APIRouter(prefix="/v1/checkouts", tags=["checkouts"])


def get_directory() -> MerchantDirectory:
    return build_merchant_directory()


def get_checkout_service() -> CheckoutSnapshotService:
    """Dependency provider for CheckoutSnapshotService (overridden in tests/app setup)."""
    return build_checkout_service()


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
