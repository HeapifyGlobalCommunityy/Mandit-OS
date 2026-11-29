"""Published interface of the tool gateway (modules/02 section 5, REFERENCE section 10).

Team 1 grants these scopes in KYA credentials; Team 6 uses the tool names in the harness.
"""

from __future__ import annotations

from typing import Literal

ToolStatus = Literal["OK", "DENIED", "BLOCKED", "NEEDS_USER", "PENDING", "PAID", "FAILED"]
ReasonClass = Literal["IDENTITY", "MANDATE", "SAFETY", "VERIFICATION", "POLICY", "PAYMENT"]

# Tool -> (required KYA scope, rate limit per agent per minute). modules/02 section 5.2.
TOOLS: dict[str, tuple[str, int]] = {
    "transaction.open": ("transaction:open", 10),
    "merchant.search": ("merchant:read", 60),
    "merchant.get_product": ("merchant:read", 120),
    "web.fetch": ("web:fetch", 30),
    "merchant.create_checkout": ("checkout:create", 10),
    "purchase.propose": ("purchase:propose", 10),
    "purchase.status": ("purchase:read", 120),
    "purchase.request_execution": ("purchase:execute", 5),
}

TOOL_SCOPES: dict[str, str] = {name: scope for name, (scope, _) in TOOLS.items()}
