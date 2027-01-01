/**
 * Merchants the mandate form offers, resolved through the registry (GET /v1/merchants/{id}).
 * The API has no list endpoint yet (Team 3), so the candidate ids are configured here
 * (MANDIT_CONSOLE_MERCHANTS); domains, names and status always come from the registry.
 */
import { apiUrl } from "@/lib/server";

export const dynamic = "force-dynamic";

const DEFAULT_MERCHANTS = "mer_croma_demo,mer_reliance_demo";

export async function GET(): Promise<Response> {
  const ids = (process.env.MANDIT_CONSOLE_MERCHANTS ?? DEFAULT_MERCHANTS)
    .split(",")
    .map((s) => s.trim())
    .filter((s) => /^[A-Za-z0-9_-]{1,80}$/.test(s));
  const merchants = await Promise.all(
    ids.map(async (id) => {
      const r = await fetch(apiUrl(`/v1/merchants/${id}`), { cache: "no-store" }).catch(() => null);
      return r?.ok ? await r.json() : null;
    }),
  );
  return Response.json(
    { merchants: merchants.filter(Boolean) },
    { headers: { "Cache-Control": "no-store" } },
  );
}
