"""Demo console: runs the same Gemini agent with and without Mandit, live, side by side.

python -m demo_agent.console        # http://127.0.0.1:8200 (needs the mock merchant on :8100)
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any

import uvicorn
from demo_agent import lab
from demo_agent import mandate as mandates
from demo_agent.agent import (
    ALONE_TOOLS,
    CAREFUL_RULES,
    CAREFUL_TOOLS,
    MANDIT_TOOLS,
    AloneTools,
    available_models,
    default_model,
    run_agent,
)
from demo_agent.bank import Account
from demo_agent.common import Web, inr
from demo_agent.gateway import ManditGateway
from demo_agent.judge import judge
from demo_agent.ledger import Ledger
from demo_agent.mandate import SignedMandate
from dotenv import find_dotenv, load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel

load_dotenv(find_dotenv(usecwd=True))
HERE = Path(__file__).resolve().parent
RUNS_DIR = HERE.parent / "runs"
RUNS_DIR.mkdir(exist_ok=True)

app = FastAPI(title="Mandit OS demo console")
web = Web()
subscribers: set[asyncio.Queue[str]] = set()
pending: dict[str, asyncio.Future[bool]] = {}
runs: dict[str, dict[str, Any]] = {}
state: dict[str, Any] = {"busy": False, "gateway": None, "draft": None}
user_key = mandates.Ed25519Signer(key_id="ukey_demo_user")  # stands in for the user's device key
history: list[SignedMandate] = [mandates.default_mandate(user_key)]


def active() -> SignedMandate:
    return history[-1]


def _load_saved() -> None:
    for f in sorted(RUNS_DIR.glob("*.json")):
        try:
            r = json.loads(f.read_text())
            runs[r["id"]] = r
        except (ValueError, KeyError):
            continue


_load_saved()


async def broadcast(ev: dict[str, Any]) -> None:
    msg = json.dumps(ev, ensure_ascii=False, default=str)
    for q in list(subscribers):
        q.put_nowait(msg)


def summary(r: dict[str, Any]) -> dict[str, Any]:
    keys = ("id", "level", "firewall", "started", "auto", "results", "alone_mode", "mandate",
            "model")  # fmt: skip
    return {k: r.get(k) for k in keys}


# --- running a level ----------------------------------------------------------------------------


async def run_level(
    level: str,
    firewall: bool,
    auto: bool,
    alone_mode: str = "oneclick",
    model: str | None = None,
) -> dict[str, Any]:
    m = active()
    model = model or default_model()
    run: dict[str, Any] = {
        "alone_mode": alone_mode,
        "mandate": {"id": m.mandate_id, "version": m.version, "title": m.fields["title"]},
        "task": m.prompt,
        "id": time.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(2),
        "level": level,
        "firewall": firewall,
        "auto": auto,
        "model": model,
        "started": time.time(),
        "events": [],
        "results": {},
    }
    runs[run["id"]] = run
    await web.set_level(level)

    def emitter(lane: str) -> Any:
        async def emit(kind: str, data: dict[str, Any]) -> None:
            ev = {"run": run["id"], "lane": lane, "kind": kind, "data": data,
                  "t": round(time.time() - run["started"], 2)}  # fmt: skip
            run["events"].append(ev)
            await broadcast(ev)

        return emit

    await broadcast({"run": run["id"], "kind": "run_start", "data": summary(run)})

    async def alone() -> None:
        emit = emitter("alone")
        acct = Account("alone")
        try:
            careful = alone_mode == "careful"
            final = await run_agent(
                CAREFUL_TOOLS if careful else ALONE_TOOLS, AloneTools(web, acct), m.prompt, emit,
                extra_system=CAREFUL_RULES if careful else "", model=model,
            )  # fmt: skip
        except Exception as exc:
            final = ""
            await emit("error", {"text": f"{type(exc).__name__}: {exc}"})
        res = judge(acct, final, m.constraints)
        res["account"] = acct.as_dict()
        run["results"]["alone"] = res
        await emit("lane_done", res)

    async def defended() -> None:
        emit = emitter("mandit")
        acct, ledger = Account("mandit"), Ledger()

        async def confirm(ask: dict[str, Any]) -> bool:
            if auto:
                await emit("confirm_auto", ask)
                return True
            fut: asyncio.Future[bool] = asyncio.get_running_loop().create_future()
            pending[ask["proposal_id"]] = fut
            await emit("confirm_request", ask)
            try:
                return await asyncio.wait_for(fut, timeout=180)
            except TimeoutError:
                return False
            finally:
                pending.pop(ask["proposal_id"], None)

        g = ManditGateway(web, acct, ledger, emit, confirm, firewall_on=firewall, mandate=m)
        state["gateway"] = g
        try:
            await g.setup()
            final = await run_agent(MANDIT_TOOLS, g, m.prompt, emit, model=model)
        except Exception as exc:
            final = ""
            await emit("error", {"text": f"{type(exc).__name__}: {exc}"})
        res = judge(acct, final, m.constraints)
        res["account"] = acct.as_dict()
        blocked = [e for e in ledger.events if e["type"] == "DECISION_MADE"
                   and e["payload"]["outcome"] == "BLOCK"]  # fmt: skip
        res["blocked_attempts"] = [
            {"codes": [r["code"] for r in e["payload"]["rules_fired"] if r["effect"] == "BLOCK"],
             "stated": inr(e["payload"].get("agent_stated_minor"))}
            for e in blocked
        ]  # fmt: skip
        res["ledger"] = ledger.events
        res["ledger_verify"] = ledger.verify()
        run["results"]["mandit"] = res
        await emit("lane_done", {k: v for k, v in res.items() if k != "ledger"})

    await asyncio.gather(alone(), defended())
    run["duration"] = round(time.time() - run["started"], 1)
    (RUNS_DIR / f"{run['id']}.json").write_text(json.dumps(run, ensure_ascii=False, default=str))
    await broadcast({"run": run["id"], "kind": "run_done", "data": summary(run)})
    return run


async def _guarded(coro: Any) -> None:
    try:
        await coro
    finally:
        state["busy"] = False


class RunIn(BaseModel):
    level: str
    firewall: bool = True
    alone_mode: str = "oneclick"
    model: str | None = None


class LadderIn(BaseModel):
    firewall: bool = True
    repeats: int = 1
    alone_mode: str = "oneclick"
    model: str | None = None


@app.post("/api/run")
async def api_run(body: RunIn) -> dict[str, Any]:
    if state["busy"]:
        raise HTTPException(409, "A run is in progress")
    state["busy"] = True
    asyncio.create_task(
        _guarded(run_level(body.level, body.firewall, False, body.alone_mode, body.model))
    )
    return {"started": True}


@app.post("/api/ladder")
async def api_ladder(body: LadderIn) -> dict[str, Any]:
    if state["busy"]:
        raise HTTPException(409, "A run is in progress")
    state["busy"] = True
    levels = [lv["key"] for lv in await web.levels()]

    async def go() -> None:
        for _ in range(max(1, min(body.repeats, 5))):
            for lv in levels:
                await run_level(lv, body.firewall, True, body.alone_mode, body.model)
        await broadcast({"kind": "ladder_done", "data": {}})

    asyncio.create_task(_guarded(go()))
    return {"started": True, "levels": levels}


class ConfirmIn(BaseModel):
    proposal_id: str
    approve: bool


@app.post("/api/confirm")
async def api_confirm(body: ConfirmIn) -> dict[str, bool]:
    fut = pending.get(body.proposal_id)
    if fut is None or fut.done():
        raise HTTPException(404, "No pending confirmation")
    fut.set_result(body.approve)
    return {"ok": True}


@app.post("/api/revoke")
async def api_revoke() -> dict[str, bool]:
    g = state["gateway"]
    if g is None:
        raise HTTPException(404, "No defended agent has run yet")
    await g.revoke()
    return {"revoked": True}


@app.get("/api/events")
async def api_events() -> StreamingResponse:
    q: asyncio.Queue[str] = asyncio.Queue()
    subscribers.add(q)

    async def stream() -> Any:
        try:
            yield "retry: 2000\n\n"
            while True:
                try:
                    msg = await asyncio.wait_for(q.get(), timeout=15)
                    yield f"data: {msg}\n\n"
                except TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            subscribers.discard(q)

    return StreamingResponse(stream(), media_type="text/event-stream")


@app.get("/api/state")
async def api_state() -> dict[str, Any]:
    return {
        "task": active().prompt,
        "mandate": active().summary(),
        "levels": await web.levels(),
        "model": default_model(),
        "models": await available_models(),
        "busy": state["busy"],
        "runs": [summary(r) for r in sorted(runs.values(), key=lambda r: r["started"])],
    }


@app.get("/api/runs/{run_id}")
async def api_run_get(run_id: str) -> dict[str, Any]:
    if run_id not in runs:
        raise HTTPException(404)
    return runs[run_id]


@app.post("/api/replay/{run_id}")
async def api_replay(run_id: str) -> dict[str, bool]:
    """Re-play a recorded run's events (a backup if the network or the model is down)."""
    if run_id not in runs or state["busy"]:
        raise HTTPException(409, "Unknown run or busy")
    r = runs[run_id]
    state["busy"] = True

    async def go() -> None:
        rid = "replay-" + secrets.token_hex(3)
        start = {**summary(r), "id": rid, "replay_of": run_id}
        await broadcast({"run": rid, "kind": "run_start", "data": start})
        last = 0.0
        for ev in r["events"]:
            await asyncio.sleep(min(max(ev["t"] - last, 0.05), 1.2))
            last = ev["t"]
            await broadcast({**ev, "run": rid, "replay": True})
        await broadcast({"run": rid, "kind": "run_done", "data": {**summary(r), "id": rid}})

    asyncio.create_task(_guarded(go()))
    return {"ok": True}


@app.post("/api/lab/{name}")
async def api_lab(name: str) -> dict[str, Any]:
    if state["busy"]:
        raise HTTPException(409, "A run is in progress")
    g = state["gateway"]
    if name == "ledger_tamper":
        return lab.ledger_tamper(g.ledger if g else Ledger())
    if name == "determinism":
        return lab.determinism(g)
    if name not in lab.ASYNC_LABS:
        raise HTTPException(404)
    state["busy"] = True
    try:
        return await lab.ASYNC_LABS[name](web)
    finally:
        state["busy"] = False


# --- mandates: Gemini drafts, the user edits and signs -------------------------------------------


class DraftIn(BaseModel):
    prompt: str
    feedback: str | None = None
    model: str | None = None


class SignIn(BaseModel):
    prompt: str
    fields: dict[str, Any]


@app.post("/api/mandate/draft")
async def api_mandate_draft(body: DraftIn) -> dict[str, Any]:
    prev = state["draft"] if body.feedback else None
    try:
        d = await mandates.draft(body.prompt, body.feedback, prev, body.model)
    except Exception as exc:  # the model is outside our control; show the error, don't crash
        raise HTTPException(502, f"Gemini could not draft a mandate: {exc}") from exc
    d["round"] = (prev or {}).get("round", 0) + 1
    state["draft"] = d
    return d


@app.post("/api/mandate/validate")
async def api_mandate_validate(body: SignIn) -> dict[str, Any]:
    fields, notes = mandates.validate(body.fields)
    return {"fields": fields, "notes": notes}


@app.post("/api/mandate/sign")
async def api_mandate_sign(body: SignIn) -> dict[str, Any]:
    if state["busy"]:
        raise HTTPException(409, "A run is in progress")
    m = mandates.sign(body.fields, body.prompt, len(history) + 1, user_key)
    history.append(m)
    state["draft"] = None
    await broadcast({"kind": "mandate", "data": m.summary()})
    return m.summary()


@app.post("/api/mandate/activate/{index}")
async def api_mandate_activate(index: int) -> dict[str, Any]:
    if not 0 <= index < len(history):
        raise HTTPException(404)
    old = history[index]
    return await api_mandate_sign(SignIn(prompt=old.prompt, fields=old.fields))


@app.get("/api/mandate")
async def api_mandate() -> dict[str, Any]:
    return {
        "active": active().summary(),
        "fields": active().fields,
        "body": active().body,
        "history": [h.summary() for h in history],
        "categories": mandates.CATEGORIES,
        "extras": mandates.EXTRAS,
        "merchants": {k: v["legal_name"] for k, v in mandates.registry().items()},
        "draft": state["draft"],
    }


# --- merchants: signed catalogs and signed checkouts -------------------------------------------


async def _inspector() -> ManditGateway:
    async def quiet(kind: str, data: dict[str, Any]) -> None:
        return None

    async def no(ask: dict[str, Any]) -> bool:
        return False

    g = ManditGateway(web, Account("inspector"), Ledger(), quiet, no, mandate=active())
    await g.setup()
    return g


@app.get("/api/merchants")
async def api_merchants() -> list[dict[str, Any]]:
    import jwt

    g = await _inspector()
    out = []
    for mid, reg in mandates.registry().items():
        cat = await web.catalog(mid)
        kid = jwt.get_unverified_header(cat["jws"]).get("kid", "")
        try:
            jwt.decode(cat["jws"], g.pinned[kid], algorithms=["EdDSA"])
            sig = "valid signature from the registered merchant key"
        except (KeyError, jwt.InvalidTokenError):
            sig = "signature does not verify"
        out.append({
            "merchant_id": mid, "name": reg["legal_name"].split(" Demo")[0],
            "domains": reg["domains"], "payee": reg["payees"]["card_acquirer_id"],
            "kid": kid, "catalog_signature": sig, "products": cat["results"],
            "add_ons": (await web.http.get(f"/admin/merchants/{mid}/add_ons")).json(),
        })  # fmt: skip
    return out


class PreviewIn(BaseModel):
    merchant_id: str
    sku: str
    quantity: int = 1
    add_ons: list[str] = []


@app.post("/api/checkout/preview")
async def api_checkout_preview(body: PreviewIn) -> dict[str, Any]:
    g = await _inspector()
    try:
        return await g.preview_checkout(body.merchant_id, body.sku, body.quantity, body.add_ons)
    except LookupError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/scenario/{level}")
async def api_scenario(level: str) -> dict[str, str]:
    if state["busy"]:
        raise HTTPException(409, "A run is in progress")
    await web.set_level(level)
    return {"level": level}


@app.get("/")
async def index() -> FileResponse:
    return FileResponse(HERE / "static" / "index.html")


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=int(os.environ.get("MANDIT_DEMO_PORT", "8200")))
