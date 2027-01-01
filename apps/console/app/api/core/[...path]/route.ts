/**
 * Proxy from the browser to the Mandit API for the routes the console uses, and no others.
 * Adds the session as a Bearer header; the browser never holds the token.
 */
import { cookies } from "next/headers";

import { SESSION_COOKIE, apiUrl, jsonError, sameOrigin } from "@/lib/server";

export const dynamic = "force-dynamic";

const ID = "[A-Za-z0-9_-]{1,80}";
const ALLOWED: Array<[string, RegExp]> = [
  ["GET", /^v1\/mandates$/],
  ["POST", /^v1\/mandates$/],
  ["GET", new RegExp(`^v1/mandates/${ID}$`)],
  ["POST", new RegExp(`^v1/mandates/${ID}/revoke$`)],
  ["POST", /^v1\/users\/me\/keys$/],
  ["GET", new RegExp(`^v1/agents/${ID}$`)],
  ["GET", new RegExp(`^v1/merchants/${ID}$`)],
  ["GET", new RegExp(`^v1/confirmations/${ID}$`)],
  ["POST", new RegExp(`^v1/confirmations/${ID}/respond$`)],
];

type Context = { params: Promise<{ path: string[] }> };

async function forward(request: Request, context: Context): Promise<Response> {
  const path = (await context.params).path.join("/");
  if (!ALLOWED.some(([method, pattern]) => method === request.method && pattern.test(path)))
    return jsonError(404, "NOT_FOUND", "Not a console route");
  if (!sameOrigin(request)) return jsonError(403, "FORBIDDEN", "Cross-site request refused");
  if (request.method === "POST" && !request.headers.get("content-type")?.startsWith("application/json"))
    return jsonError(415, "UNSUPPORTED_MEDIA_TYPE", "Send application/json");
  const token = (await cookies()).get(SESSION_COOKIE)?.value;
  const query = new URL(request.url).search;
  const headers: Record<string, string> = { accept: "application/json" };
  if (token) headers.authorization = `Bearer ${token}`;
  if (request.method === "POST") headers["content-type"] = "application/json";
  const upstream = await fetch(apiUrl(`/${path}${query}`), {
    method: request.method,
    headers,
    body: request.method === "POST" ? await request.text() : undefined,
    cache: "no-store",
  }).catch(() => null);
  if (!upstream) return jsonError(503, "DEPENDENCY_UNAVAILABLE", "The Mandit API is not reachable");
  return new Response(await upstream.text(), {
    status: upstream.status,
    headers: {
      "content-type": upstream.headers.get("content-type") ?? "application/json",
      "Cache-Control": "no-store",
    },
  });
}

export const GET = forward;
export const POST = forward;
