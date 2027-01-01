/** Console login, logout and "who am I", backed by the API's /v1/auth routes. */
import { cookies } from "next/headers";

import { SESSION_COOKIE, apiUrl, jsonError, sameOrigin } from "@/lib/server";

export const dynamic = "force-dynamic";

export async function POST(request: Request): Promise<Response> {
  if (!sameOrigin(request)) return jsonError(403, "FORBIDDEN", "Cross-site request refused");
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return jsonError(400, "VALIDATION_ERROR", "username and password are required");
  }
  const upstream = await fetch(apiUrl("/v1/auth/login"), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    cache: "no-store",
  }).catch(() => null);
  if (!upstream) return jsonError(503, "DEPENDENCY_UNAVAILABLE", "The Mandit API is not reachable");
  const data = await upstream.json().catch(() => ({}));
  if (!upstream.ok) return Response.json(data, { status: upstream.status });
  const expires = new Date(data.expires_at);
  (await cookies()).set(SESSION_COOKIE, data.session_token, {
    httpOnly: true,
    sameSite: "strict",
    secure: process.env.NODE_ENV === "production",
    path: "/",
    expires,
  });
  return Response.json({ user: data.user, expires_at: data.expires_at }, { headers: { "Cache-Control": "no-store" } });
}

export async function GET(): Promise<Response> {
  const token = (await cookies()).get(SESSION_COOKIE)?.value;
  if (!token) return jsonError(401, "UNAUTHENTICATED", "Not logged in");
  const upstream = await fetch(apiUrl("/v1/auth/me"), {
    headers: { authorization: `Bearer ${token}` },
    cache: "no-store",
  }).catch(() => null);
  if (!upstream) return jsonError(503, "DEPENDENCY_UNAVAILABLE", "The Mandit API is not reachable");
  return Response.json(await upstream.json().catch(() => ({})), {
    status: upstream.status,
    headers: { "Cache-Control": "no-store" },
  });
}

export async function DELETE(request: Request): Promise<Response> {
  if (!sameOrigin(request)) return jsonError(403, "FORBIDDEN", "Cross-site request refused");
  (await cookies()).delete(SESSION_COOKIE);
  return new Response(null, { status: 204 });
}
