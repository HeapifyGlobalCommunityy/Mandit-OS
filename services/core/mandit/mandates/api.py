"""Mount router and override both dependencies with verified auth and configured storage."""

import json
import logging
import re
from collections.abc import Awaitable, Callable
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError
from ulid import ULID

from .matching import ProposedAction
from .schemas import MandateError, MatchRequest, Revocation
from .service import Caller, MandateRegistry, service_caller, user

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/v1/mandates", tags=["mandates"])
STATUS = {
    "MANDATE_MALFORMED": 400,
    "UNAUTHENTICATED": 401,
    "FORBIDDEN": 403,
    "AGENT_NOT_BOUND_TO_MANDATE": 403,
    "NOT_FOUND": 404,
    "CONFLICT": 409,
    "MANDATE_EXPIRED": 410,
    "MANDATE_REVOKED": 410,
    "MANDATE_SUPERSEDED": 410,
    "MANDATE_SIGNATURE_INVALID": 422,
    "MANDATE_NOT_YET_VALID": 422,
    "MANDATE_EXHAUSTED": 422,
    "MANDATE_REJECTED": 422,
    "AGENT_REVOKED": 422,
    "MERCHANT_NOT_IN_REGISTRY": 422,
    "CURRENCY_MISMATCH": 422,
    "OVER_TXN_CAP": 422,
    "OVER_TOTAL_CAP": 422,
    "TXN_COUNT_EXCEEDED": 422,
    "INTERNAL_ERROR": 500,
    "DEPENDENCY_UNAVAILABLE": 503,
}


def get_caller() -> Caller | None:
    return None


def get_registry() -> MandateRegistry | None:
    return None


Auth = Annotated[Caller | None, Depends(get_caller)]
Registry = Annotated[MandateRegistry | None, Depends(get_registry)]


def unique_members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate member")
    return result


async def body(request: Request) -> Any:
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        raise MandateError("MANDATE_MALFORMED")
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > 65536:
            raise MandateError("MANDATE_MALFORMED")
        data.extend(chunk)
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique_members)
    except (ValueError, RecursionError):
        raise MandateError("MANDATE_MALFORMED") from None


async def respond(
    request: Request,
    caller: Caller | None,
    registry: MandateRegistry | None,
    action: Callable[[Caller, MandateRegistry], Awaitable[dict[str, Any]]],
    status: int = 200,
) -> JSONResponse:
    request_id = request.headers.get("x-request-id", "")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", request_id):
        request_id = f"req_{ULID()}"
    headers = {"X-Request-ID": request_id, "Cache-Control": "no-store"}
    try:
        if not caller or not caller.id:
            raise MandateError("UNAUTHENTICATED")
        if not registry:
            raise MandateError("DEPENDENCY_UNAVAILABLE")
        return JSONResponse(await action(caller, registry), status_code=status, headers=headers)
    except MandateError as exc:
        code = exc.code
    except (SQLAlchemyError, OSError):
        code = "DEPENDENCY_UNAVAILABLE"
    except Exception:
        logger.exception("mandates request failed", extra={"request_id": request_id})
        code = "INTERNAL_ERROR"
    if code not in STATUS:
        code = "INTERNAL_ERROR"
    return JSONResponse(
        {
            "error": {
                "code": code,
                "message": code.replace("_", " ").capitalize(),
                "details": {},
                "request_id": request_id,
            }
        },
        status_code=STATUS[code],
        headers=headers,
    )


@router.post("", status_code=201)
async def create(request: Request, caller: Auth, registry: Registry) -> JSONResponse:
    async def action(who: Caller, service: MandateRegistry) -> dict[str, Any]:
        user(who)
        try:
            document = await body(request)
        except MandateError as exc:
            await service.rejected(who, exc.code, None)
            raise
        return await service.create(who, document)

    return await respond(request, caller, registry, action, 201)


@router.get("")
async def list_owned(
    request: Request, caller: Auth, registry: Registry, cursor: str = "", limit: str = "50"
) -> JSONResponse:
    async def action(who: Caller, service: MandateRegistry) -> dict[str, Any]:
        if not re.fullmatch(r"[0-9]{1,3}", limit) or (
            cursor and not re.fullmatch(r"man_[0-7][0-9A-HJKMNP-TV-Z]{25}", cursor)
        ):
            raise MandateError("MANDATE_MALFORMED")
        return await service.list_owned(who, cursor, int(limit))

    return await respond(request, caller, registry, action)


@router.get("/{mandate_id}")
async def get(
    request: Request, mandate_id: str, caller: Auth, registry: Registry, version: str | None = None
) -> JSONResponse:
    async def action(who: Caller, service: MandateRegistry) -> dict[str, Any]:
        if version is None:
            return await service.get(who, mandate_id)
        if not re.fullmatch(r"[1-9][0-9]{0,9}", version) or int(version) > 2**31 - 1:
            raise MandateError("MANDATE_MALFORMED")
        return await service.get(who, mandate_id, version=int(version))

    return await respond(request, caller, registry, action)


@router.post("/{mandate_id}/revoke")
async def revoke(
    request: Request, mandate_id: str, caller: Auth, registry: Registry
) -> JSONResponse:
    async def action(who: Caller, service: MandateRegistry) -> dict[str, Any]:
        user(who)
        try:
            revocation = Revocation.model_validate(await body(request))
        except ValidationError:
            raise MandateError("MANDATE_MALFORMED") from None
        return await service.revoke(who, mandate_id, revocation.reason)

    return await respond(request, caller, registry, action)


@router.post("/{mandate_id}/match")
async def match_action(
    request: Request, mandate_id: str, caller: Auth, registry: Registry
) -> JSONResponse:
    async def action(who: Caller, service: MandateRegistry) -> dict[str, Any]:
        service_caller(who)
        try:
            req = MatchRequest.model_validate(await body(request))
        except ValidationError:
            raise MandateError("MANDATE_MALFORMED") from None
        header_txn = request.headers.get("mandit-transaction-id", "")
        if header_txn and not re.fullmatch(r"txn_[A-Za-z0-9_-]{1,64}", header_txn):
            raise MandateError("MANDATE_MALFORMED")
        txn_id = req.transaction_id or (header_txn or None)
        result = await service.match(
            mandate_id,
            ProposedAction.from_request(req),
            caller=who,
            transaction_id=txn_id,
            proposal_id=req.proposal_id,
        )
        return result.to_dict()

    return await respond(request, caller, registry, action)
