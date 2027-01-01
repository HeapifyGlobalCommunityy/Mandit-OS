/**
 * Server-only helpers for route handlers. The session JWT lives in an HTTP-only, SameSite=Strict
 * cookie: page scripts can never read it, and the API sees it only as a Bearer header added here.
 */
import "server-only";

export const SESSION_COOKIE = "mandit_session";

export function apiUrl(path: string): string {
  const base = (process.env.MANDIT_API_URL ?? "http://127.0.0.1:8000").replace(/\/+$/, "");
  return `${base}${path}`;
}

/** Refuse cross-site state changes: the Origin of a non-GET request must be this app. */
export function sameOrigin(request: Request): boolean {
  if (request.method === "GET" || request.method === "HEAD") return true;
  const origin = request.headers.get("origin");
  if (!origin) return false;
  const host = request.headers.get("x-forwarded-host") ?? request.headers.get("host");
  try {
    return new URL(origin).host === host;
  } catch {
    return false;
  }
}

export function jsonError(status: number, code: string, message: string): Response {
  return Response.json({ error: { code, message, details: {} } }, { status, headers: { "Cache-Control": "no-store" } });
}
