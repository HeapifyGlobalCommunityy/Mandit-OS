"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useCallback, useEffect, useState } from "react";

import { ApiError, core } from "@/lib/api";
import { loadKey, type StoredKey } from "@/lib/keystore";
import { signChallenge } from "@/lib/mandate";
import { type Currency, formatMinor } from "@/lib/money";
import { reasonText } from "@/lib/reasons";
import { useUser } from "@/lib/session";

interface Display {
  merchant: { merchant_id: string; legal_name: string };
  items: { title: string; quantity: number; amount_minor: number }[];
  tax_minor: number;
  fees_minor: number;
  total_minor: number;
  currency: Currency;
  payment_method: string;
  delivery_eta_days: number;
  reasons: { code: string; template_id?: string; params?: Record<string, unknown> }[];
}

interface Confirmation {
  confirmation_id: string;
  decision_id: string;
  proposal_hash: string;
  display: Display;
  challenge: string;
  status: string;
  expires_at: string;
}

function useCountdown(until: string | undefined): number {
  const [left, setLeft] = useState(0);
  useEffect(() => {
    if (!until) return;
    const tick = () => setLeft(Math.max(0, Math.floor((new Date(until).getTime() - Date.now()) / 1000)));
    tick();
    const timer = setInterval(tick, 1000);
    return () => clearInterval(timer);
  }, [until]);
  return left;
}

export default function ConfirmationPage() {
  const user = useUser();
  const { id } = useParams<{ id: string }>();
  const [conf, setConf] = useState<Confirmation | null>(null);
  const [key, setKey] = useState<StoredKey | null>(null);
  const [error, setError] = useState("");
  const [done, setDone] = useState("");
  const [busy, setBusy] = useState(false);
  const left = useCountdown(conf?.expires_at);

  const load = useCallback(() => {
    core<Confirmation>(`v1/confirmations/${id}`)
      .then(setConf)
      .catch((e) => setError(e instanceof ApiError ? e.message : String(e)));
  }, [id]);
  useEffect(() => {
    if (!user) return;
    load();
    loadKey(user.user_id).then((k) => setKey(k ?? null));
  }, [user, load]);

  async function respond(response: "APPROVE" | "REJECT") {
    if (!conf || !key) return;
    setBusy(true);
    setError("");
    try {
      const value = await signChallenge(conf.challenge, key.privateKey);
      const result = await core<{ status: string; outcome: string | null }>(`v1/confirmations/${id}/respond`, {
        method: "POST",
        body: { response, signature: { alg: "ES256", key_id: key.keyId, signed_digest: conf.challenge, value } },
      });
      setDone(response === "APPROVE" ? `Approved. Decision: ${result.outcome ?? result.status}.` : "Rejected. Nothing will be paid.");
      load();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  if (!user) return null;
  if (!conf)
    return (
      <>
        <h1>Confirm a purchase</h1>
        {error ? <div className="error">{error}</div> : <p>Loading…</p>}
      </>
    );
  const d = conf.display;
  const money = (v: number) => formatMinor(v, d.currency);
  const pricier = d.reasons.find((r) => r.code === "PRICIER_ALTERNATIVE_CHOSEN");
  const alternative = pricier?.params?.alternative as { title: string; total_minor: number } | undefined;
  const pending = conf.status === "PENDING" && left > 0;
  return (
    <>
      <h1>
        Confirm a purchase <span className={`badge ${pending ? "PENDING" : conf.status}`}>{pending ? "PENDING" : conf.status === "PENDING" ? "EXPIRED" : conf.status}</span>
      </h1>
      <p className="lead">
        Built from the merchant&apos;s signed checkout and the registry. Nothing here was written by the agent.
      </p>
      <div className="panel">
        <dl className="facts">
          <dt>Merchant</dt>
          <dd>
            {d.merchant.legal_name} <span className="mono">({d.merchant.merchant_id})</span>
          </dd>
          <dt>Pay with</dt>
          <dd>{d.payment_method}</dd>
          <dt>Delivery</dt>
          <dd>in {d.delivery_eta_days} day(s)</dd>
        </dl>
        <table style={{ marginTop: 14 }}>
          <thead>
            <tr>
              <th>Item</th>
              <th>Qty</th>
              <th style={{ textAlign: "right" }}>Amount</th>
            </tr>
          </thead>
          <tbody>
            {d.items.map((item) => (
              <tr key={item.title}>
                <td>{item.title}</td>
                <td>{item.quantity}</td>
                <td style={{ textAlign: "right" }}>{money(item.amount_minor)}</td>
              </tr>
            ))}
            <tr>
              <td colSpan={2}>Tax</td>
              <td style={{ textAlign: "right" }}>{money(d.tax_minor)}</td>
            </tr>
            <tr>
              <td colSpan={2}>Fees</td>
              <td style={{ textAlign: "right" }}>{money(d.fees_minor)}</td>
            </tr>
            <tr>
              <th colSpan={2}>Total</th>
              <th style={{ textAlign: "right", fontSize: 16, color: "var(--ink)" }}>{money(d.total_minor)}</th>
            </tr>
          </tbody>
        </table>
        <h2>Why Mandit is asking you</h2>
        <ul>
          {d.reasons.map((r) => (
            <li key={r.code}>{reasonText(r.code, r.params ?? {}, d.currency)}</li>
          ))}
        </ul>
        {alternative && (
          <div className="row">
            <div className="card">
              <h3>Chosen by the agent</h3>
              <p>{d.items[0]?.title}</p>
              <p>
                <strong>{money(d.total_minor)}</strong>
              </p>
            </div>
            <div className="card">
              <h3>Cheapest matching option</h3>
              <p>{alternative.title}</p>
              <p>
                <strong>{money(alternative.total_minor)}</strong>
              </p>
            </div>
          </div>
        )}
        {error && <div className="error">{error}</div>}
        {done && <div className="success">{done}</div>}
        {pending && !done && (
          <>
            {!key && (
              <div className="notice">
                Approving needs your signing key in this browser. <Link href="/settings/keys">Signing key</Link>.
              </div>
            )}
            <div className="actions">
              <button type="button" onClick={() => respond("APPROVE")} disabled={busy || !key}>
                Approve and sign
              </button>
              <button type="button" className="danger" onClick={() => respond("REJECT")} disabled={busy || !key}>
                Reject
              </button>
              <span className="hint">
                Expires in {Math.floor(left / 60)}:{String(left % 60).padStart(2, "0")}
              </span>
            </div>
          </>
        )}
        <p className="hint">
          Mandit only asks you about purchases inside your mandate. Anything outside it is blocked, never sent here;
          to allow it, create a new mandate.
        </p>
      </div>
    </>
  );
}
