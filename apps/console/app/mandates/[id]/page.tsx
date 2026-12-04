"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useCallback, useEffect, useState } from "react";

import { ApiError, core } from "@/lib/api";
import type { Constraints } from "@/lib/mandate";
import { formatMinor } from "@/lib/money";
import { useUser } from "@/lib/session";

interface Detail {
  mandate_id: string;
  agent_id: string;
  agent_key_thumbprint: string;
  task_description: string;
  constraints: Constraints;
  not_before: string;
  expires_at: string;
  created_at: string;
  revoked_at: string | null;
  status: string;
  digest: string;
  signature: { key_id: string };
  spent_minor: number;
  txn_count: number;
  remaining_minor: number;
}

const REASONS = [
  ["user_request", "I no longer want this"],
  ["agent_misbehaving", "The agent is misbehaving"],
  ["compromised", "My device or key may be compromised"],
] as const;

export default function MandateDetail() {
  const user = useUser();
  const { id } = useParams<{ id: string }>();
  const [m, setM] = useState<Detail | null>(null);
  const [error, setError] = useState("");
  const [reason, setReason] = useState<string>(REASONS[0][0]);
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    core<Detail>(`v1/mandates/${id}`)
      .then(setM)
      .catch((e) => setError(e instanceof ApiError ? e.message : String(e)));
  }, [id]);
  useEffect(() => {
    if (user) load();
  }, [user, load]);

  async function revoke() {
    if (!confirm("Revoke this mandate? The agent can no longer spend under it. This cannot be undone.")) return;
    setBusy(true);
    setError("");
    try {
      await core(`v1/mandates/${id}/revoke`, { method: "POST", body: { reason } });
      load();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  if (!user) return null;
  if (!m) return error ? <div className="error">{error}</div> : <p>Loading…</p>;
  const c = m.constraints;
  const money = (v: number) => formatMinor(v, c.currency);
  return (
    <>
      <p>
        <Link href="/mandates">← Mandates</Link>
      </p>
      <h1>
        Mandate <span className={`badge ${m.status}`}>{m.status}</span>
      </h1>
      <p className="lead mono">{m.mandate_id}</p>
      {error && <div className="error">{error}</div>}
      <div className="panel">
        <h2 style={{ marginTop: 0 }}>Task (not enforced)</h2>
        <p>{m.task_description}</p>
        <h2>Constraints (enforced)</h2>
        <dl className="facts">
          <dt>Merchants</dt>
          <dd className="mono">{c.allowed_merchants.join(", ")}</dd>
          <dt>Domains</dt>
          <dd className="mono">{c.allowed_domains.join(", ")}</dd>
          <dt>Categories</dt>
          <dd>{c.allowed_categories.join(", ")}</dd>
          <dt>Per purchase</dt>
          <dd>up to {money(c.max_amount_per_txn_minor)}</dd>
          <dt>In total</dt>
          <dd>
            up to {money(c.max_amount_total_minor)} over at most {c.max_txn_count} purchase(s)
          </dd>
          <dt>Ask me first above</dt>
          <dd>{money(c.approval_threshold_minor)}</dd>
          <dt>Payment methods</dt>
          <dd>{c.payment_methods.join(", ")}</dd>
          <dt>Delivery</dt>
          <dd>within {c.max_delivery_days} day(s)</dd>
          <dt>Returns</dt>
          <dd>
            {c.require_refund_policy ? `refund policy required, at least ${c.min_returns_window_days} day(s)` : "not required"}
          </dd>
          <dt>Never allow line types</dt>
          <dd>{c.forbidden_line_types.length ? c.forbidden_line_types.join(", ") : "none"}</dd>
          <dt>Selection rule</dt>
          <dd>{c.selection_rule}</dd>
          <dt>Valid</dt>
          <dd>
            {new Date(m.not_before).toLocaleString()} to {new Date(m.expires_at).toLocaleString()}
          </dd>
        </dl>
        <h2>Spending</h2>
        <dl className="facts">
          <dt>Spent</dt>
          <dd>
            {money(m.spent_minor)} in {m.txn_count} purchase(s)
          </dd>
          <dt>Remaining</dt>
          <dd>{money(m.remaining_minor)}</dd>
        </dl>
        <p className="hint">Spend tracking starts when spend reservation (Team 1 R10) is built.</p>
        <h2>Signature</h2>
        <dl className="facts">
          <dt>Agent</dt>
          <dd className="mono">{m.agent_id}</dd>
          <dt>Agent key thumbprint</dt>
          <dd className="mono">{m.agent_key_thumbprint}</dd>
          <dt>Signed digest</dt>
          <dd className="mono">{m.digest}</dd>
          <dt>Signing key</dt>
          <dd className="mono">{m.signature.key_id}</dd>
          <dt>Created</dt>
          <dd>{new Date(m.created_at).toLocaleString()}</dd>
          {m.revoked_at && (
            <>
              <dt>Revoked</dt>
              <dd>{new Date(m.revoked_at).toLocaleString()}</dd>
            </>
          )}
        </dl>
      </div>
      {m.status === "ACTIVE" && (
        <div className="panel">
          <h2 style={{ marginTop: 0 }}>Revoke</h2>
          <label htmlFor="reason">Reason</label>
          <select id="reason" value={reason} onChange={(e) => setReason(e.target.value)}>
            {REASONS.map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
          <div className="actions">
            <button type="button" className="danger" onClick={revoke} disabled={busy}>
              {busy ? "Revoking…" : "Revoke mandate"}
            </button>
          </div>
        </div>
      )}
    </>
  );
}
