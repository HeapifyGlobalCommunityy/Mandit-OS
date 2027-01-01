/** Browser-side calls. Everything goes through this app's /api routes (same origin). */
export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
  ) {
    super(message);
  }
}

// Plain-language messages for the codes these screens can receive (REFERENCE Appendix B).
const MESSAGES: Record<string, string> = {
  UNAUTHENTICATED: "Your session has ended. Log in again.",
  SESSION_INVALID: "Your session has ended. Log in again.",
  LOGIN_FAILED: "Unknown user name or wrong password.",
  FORBIDDEN: "You are not allowed to do that.",
  NOT_FOUND: "Not found.",
  CONFLICT: "That already exists. Reload and try again.",
  MANDATE_MALFORMED: "The mandate was refused as malformed. Check every field.",
  MANDATE_SIGNATURE_INVALID:
    "The signature was not accepted. Your signing key may not be registered for this account: open Signing key.",
  AGENT_REVOKED: "That agent, or its key, is no longer active.",
  MERCHANT_NOT_IN_REGISTRY: "A chosen merchant is not a verified registry merchant, or its domains changed.",
  DEPENDENCY_UNAVAILABLE: "A service Mandit needs is not available right now.",
  VALIDATION_ERROR: "Some values were not accepted.",
  CONFIRMATION_EXPIRED: "This confirmation has expired.",
  CONFIRMATION_INVALIDATED: "The purchase changed after this confirmation was created, so it can no longer be approved.",
  CHALLENGE_MISMATCH: "The approval did not match this confirmation.",
  SIGNATURE_INVALID: "The approval signature was not accepted.",
  USER_KEY_INVALID: "Your signing key is not registered or not active.",
};

export function explain(code: string, fallback?: string): string {
  return MESSAGES[code] ?? fallback ?? `The request failed (${code}).`;
}

export async function call<T>(path: string, init?: { method?: string; body?: unknown }): Promise<T> {
  const response = await fetch(path, {
    method: init?.method ?? "GET",
    headers: init?.body !== undefined ? { "content-type": "application/json" } : undefined,
    body: init?.body !== undefined ? JSON.stringify(init.body) : undefined,
    cache: "no-store",
  });
  const text = await response.text();
  const data = text ? JSON.parse(text) : null;
  if (!response.ok) {
    // Mandit errors: {"error": {...}}; FastAPI HTTPException: {"detail": {...}}.
    const err = data?.error ?? data?.detail ?? {};
    const code = typeof err.code === "string" ? err.code : `HTTP_${response.status}`;
    throw new ApiError(response.status, code, explain(code, err.message));
  }
  return data as T;
}

export function core<T>(path: string, init?: { method?: string; body?: unknown }): Promise<T> {
  return call<T>(`/api/core/${path.replace(/^\//, "")}`, init);
}
