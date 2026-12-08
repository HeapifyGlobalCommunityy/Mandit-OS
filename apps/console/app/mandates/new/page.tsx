"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { type FormEvent, useEffect, useState } from "react";

import { ApiError, call, core } from "@/lib/api";
import { loadKey, type StoredKey } from "@/lib/keystore";
import {
  type PaymentMethod,
  type SelectionRule,
  type UnsignedMandate,
  digest,
  newMandateId,
  newNonce,
  sign,
  timestamp,
  validate,
} from "@/lib/mandate";
import { type Currency, formatMinor, toMinor } from "@/lib/money";
import { useUser } from "@/lib/session";

interface Merchant {
  merchant_id: string;
  legal_name: string;
  domains: string[];
  categories: string[];
  status: string;
}

interface Agent {
  agent_id: string;
  name: string;
  version: string;
  status: string;
  keys: { key_id: string; key_thumbprint: string; status: string }[];
}

interface Review {
  mandate: UnsignedMandate;
  canonical: string;
  digestHex: string;
  merchants: Merchant[];
  agent: Agent;
}

function inDays(days: number): string {
  const d = new Date(Date.now() + days * 86_400_000);
  d.setSeconds(0, 0);
  return new Date(d.getTime() - d.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
}

function list(text: FormDataEntryValue | null): string[] {
  return String(text ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

export default function NewMandate() {
  const user = useUser();
  const router = useRouter();
  const [merchants, setMerchants] = useState<Merchant[]>([]);
  const [key, setKey] = useState<StoredKey | null | undefined>(undefined);
  const [agent, setAgent] = useState<Agent | null>(null);
  const [agentId, setAgentId] = useState("");
  const [problems, setProblems] = useState<string[]>([]);
  const [review, setReview] = useState<Review | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!user) return;
    loadKey(user.user_id).then((k) => setKey(k ?? null));
    call<{ merchants: Merchant[] }>("/api/config").then((r) =>
      setMerchants(r.merchants.filter((m) => m.status === "VERIFIED")),
    );
  }, [user]);

  async function lookUpAgent() {
    setAgent(null);
    setProblems([]);
    try {
      setAgent(await core<Agent>(`v1/agents/${encodeURIComponent(agentId.trim())}`));
    } catch (e) {
      setProblems([e instanceof ApiError && e.status === 404 ? "No agent with that id that you may delegate to." : String(e instanceof Error ? e.message : e)]);
    }
  }

  async function prepare(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!user) return;
    const f = new FormData(event.currentTarget);
    const currency = String(f.get("currency")) as Currency;
    const found: string[] = [];
    const amount = (name: string, label: string): number => {
      try {
        return toMinor(String(f.get(name) ?? ""), currency);
      } catch (e) {
        found.push(`${label}: ${(e as Error).message}`);
        return 0;
      }
    };
    const chosen = merchants.filter((m) => f.getAll("merchants").includes(m.merchant_id));
    const activeKey = agent?.status === "ACTIVE" ? agent.keys.find((k) => k.status === "ACTIVE") : undefined;
    const startsAt = new Date();
    startsAt.setMilliseconds(0);
    const mandate: UnsignedMandate = {
      mandate_id: newMandateId(),
      version: 1,
      supersedes: null,
      user_id: user.user_id,
      agent_id: agent?.agent_id ?? "",
      agent_key_thumbprint: activeKey?.key_thumbprint ?? "",
      task_description: String(f.get("task") ?? "").trim(),
      constraints: {
        allowed_merchants: chosen.map((m) => m.merchant_id).sort(),
        // Exactly the registry domains of the chosen merchants (the server checks equality).
        allowed_domains: [...new Set(chosen.flatMap((m) => m.domains))].sort(),
        allowed_categories: list(f.get("categories")),
        currency,
        max_amount_per_txn_minor: amount("per_txn", "Per purchase"),
        max_amount_total_minor: amount("total", "In total"),
        max_txn_count: Number(f.get("count")),
        approval_threshold_minor: amount("threshold", "Ask me first above"),
        payment_methods: f.getAll("payment_methods").map(String) as PaymentMethod[],
        require_refund_policy: f.get("refund") === "on",
        min_returns_window_days: Number(f.get("returns_days") || 0),
        max_delivery_days: Number(f.get("delivery_days")),
        forbidden_line_types: f.getAll("forbidden").map(String),
        selection_rule: String(f.get("selection")) as SelectionRule,
      },
      not_before: timestamp(startsAt),
      expires_at: timestamp(new Date(String(f.get("expires")))),
      nonce: newNonce(),
    };
    found.push(...validate(mandate));
    if (!agent) found.push("Look up the agent first.");
    else if (!activeKey) found.push("That agent is not active or has no active key.");
    setProblems(found);
    if (found.length) return;
    const { canonical, bytes } = await digest(mandate);
    setReview({
      mandate,
      canonical,
      digestHex: Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(""),
      merchants: chosen,
      agent: agent as Agent,
    });
    window.scrollTo(0, 0);
  }

  async function signAndSubmit() {
    if (!review || !key) return;
    setBusy(true);
    setProblems([]);
    try {
      const signed = await sign(review.mandate, key.privateKey, key.keyId);
      await core("v1/mandates", { method: "POST", body: signed });
      router.push(`/mandates/${signed.mandate_id}`);
    } catch (e) {
      setProblems([e instanceof ApiError ? e.message : String(e)]);
      setBusy(false);
    }
  }

  if (!user || key === undefined) return null;
  if (key === null)
    return (
      <>
        <h1>New mandate</h1>
        <div className="notice">
          You need a signing key in this browser first. <Link href="/settings/keys">Create one</Link>.
        </div>
      </>
    );

  if (review) {
    const c = review.mandate.constraints;
    const money = (v: number) => formatMinor(v, c.currency);
    return (
      <>
        <h1>Review and sign</h1>
        <p className="lead">Read this carefully. Signing gives your agent exactly these permissions.</p>
        <div className="notice">
          <strong>Only the constraints listed are enforced. The task description is not.</strong>
        </div>
        <div className="panel">
          <h2 style={{ marginTop: 0 }}>In plain language</h2>
          <p>
            Agent <strong>{review.agent.name}</strong> (<span className="mono">{review.agent.agent_id}</span>) may buy{" "}
            <strong>{c.allowed_categories.join(", ")}</strong> from{" "}
            <strong>{review.merchants.map((m) => m.legal_name).join(", ")}</strong>, spending at most{" "}
            <strong>{money(c.max_amount_per_txn_minor)}</strong> per purchase and{" "}
            <strong>{money(c.max_amount_total_minor)}</strong> in total over at most {c.max_txn_count} purchase(s),
            paying by {c.payment_methods.join(" or ")}, with delivery within {c.max_delivery_days} day(s)
            {c.require_refund_policy ? ` and at least ${c.min_returns_window_days} day(s) to return` : ""}. Mandit
            will ask you before any purchase above <strong>{money(c.approval_threshold_minor)}</strong>
            {c.selection_rule === "CONFIRM_IF_PRICIER_THAN_CHEAPEST_MATCHING"
              ? ", and whenever the agent picks something pricier than the cheapest matching option"
              : ""}
            {c.forbidden_line_types.length ? `. Never allowed: ${c.forbidden_line_types.join(", ")}` : ""}. Valid
            until {new Date(review.mandate.expires_at).toLocaleString()}.
          </p>
          <p className="hint">Task description (shown to the agent, not enforced): {review.mandate.task_description}</p>
          <h2>Exactly what will be signed</h2>
          <p className="hint">Canonical JSON (RFC 8785). Its SHA-256 digest is signed with your key {key.keyId}.</p>
          <pre className="canonical">{review.canonical}</pre>
          <p className="mono">sha256:{review.digestHex}</p>
          {problems.map((p) => (
            <div className="error" key={p}>
              {p}
            </div>
          ))}
          <div className="actions">
            <button type="button" onClick={signAndSubmit} disabled={busy}>
              {busy ? "Signing…" : "Sign and create mandate"}
            </button>
            <button type="button" className="secondary" onClick={() => setReview(null)} disabled={busy}>
              Back to edit
            </button>
          </div>
        </div>
      </>
    );
  }

  return (
    <>
      <h1>New mandate</h1>
      <p className="lead">Amounts are in major units (rupees); they are converted exactly to paise before signing.</p>
      <form className="panel" onSubmit={prepare}>
        <label htmlFor="task">
          Task <span className="hint">shown to the agent; not enforced</span>
        </label>
        <textarea id="task" name="task" required defaultValue="Buy a gaming laptop with an RTX 4060 for daily use." />

        <label htmlFor="agent">Agent id</label>
        <div className="row">
          <input id="agent" type="text" value={agentId} onChange={(e) => setAgentId(e.target.value)} placeholder="agt_…" />
          <div style={{ flex: "0 0 auto" }}>
            <button type="button" className="secondary" onClick={lookUpAgent} disabled={!agentId.trim()}>
              Look up
            </button>
          </div>
        </div>
        {agent && (
          <p className="hint">
            {agent.name} {agent.version} · <span className={`badge ${agent.status}`}>{agent.status}</span> · key{" "}
            <span className="mono">{agent.keys.find((k) => k.status === "ACTIVE")?.key_thumbprint ?? "none active"}</span>
          </p>
        )}

        <label>Merchants</label>
        <div className="checks">
          {merchants.length === 0 && <span className="hint">No registry merchants available.</span>}
          {merchants.map((m) => (
            <label key={m.merchant_id}>
              <input type="checkbox" name="merchants" value={m.merchant_id} defaultChecked /> {m.legal_name}
            </label>
          ))}
        </div>

        <div className="row">
          <div>
            <label htmlFor="categories">
              Categories <span className="hint">comma-separated</span>
            </label>
            <input id="categories" name="categories" type="text" defaultValue="electronics.laptops" />
          </div>
          <div>
            <label htmlFor="currency">Currency</label>
            <select id="currency" name="currency" defaultValue="INR">
              <option value="INR">INR</option>
              <option value="USD">USD</option>
            </select>
          </div>
        </div>

        <div className="row">
          <div>
            <label htmlFor="per_txn">Per purchase, at most</label>
            <input id="per_txn" name="per_txn" type="text" inputMode="decimal" defaultValue="80,000" />
          </div>
          <div>
            <label htmlFor="total">In total, at most</label>
            <input id="total" name="total" type="text" inputMode="decimal" defaultValue="80,000" />
          </div>
          <div>
            <label htmlFor="count">Number of purchases</label>
            <input id="count" name="count" type="number" min={1} max={100} defaultValue={1} />
          </div>
        </div>

        <div className="row">
          <div>
            <label htmlFor="threshold">Ask me first above</label>
            <input id="threshold" name="threshold" type="text" inputMode="decimal" defaultValue="50,000" />
          </div>
          <div>
            <label htmlFor="expires">Valid until</label>
            <input id="expires" name="expires" type="datetime-local" defaultValue={inDays(7)} required />
          </div>
        </div>

        <label>Payment methods</label>
        <div className="checks">
          <label>
            <input type="checkbox" name="payment_methods" value="CARD_TOKEN" defaultChecked /> Card (token)
          </label>
          <label>
            <input type="checkbox" name="payment_methods" value="UPI_INTENT" /> UPI
          </label>
        </div>

        <div className="row">
          <div>
            <label htmlFor="delivery_days">Delivery within (days)</label>
            <input id="delivery_days" name="delivery_days" type="number" min={0} max={60} defaultValue={5} />
          </div>
          <div>
            <label htmlFor="returns_days">Minimum returns window (days)</label>
            <input id="returns_days" name="returns_days" type="number" min={0} max={365} defaultValue={7} />
          </div>
        </div>
        <div className="checks" style={{ marginTop: 10 }}>
          <label>
            <input type="checkbox" name="refund" defaultChecked /> Require a refund policy
          </label>
        </div>

        <label>Never allow these checkout lines</label>
        <div className="checks">
          {/* Line types from modules/03 section 4.3; PRODUCT, SHIPPING, TAX and DISCOUNT are always allowed. */}
          {["SUBSCRIPTION", "INSURANCE", "DONATION", "GIFT_CARD", "FEE"].map((t) => (
            <label key={t}>
              <input type="checkbox" name="forbidden" value={t} defaultChecked={t !== "FEE"} /> {t}
            </label>
          ))}
        </div>

        <label htmlFor="selection">Selection rule</label>
        <select id="selection" name="selection" defaultValue="CONFIRM_IF_PRICIER_THAN_CHEAPEST_MATCHING">
          <option value="CONFIRM_IF_PRICIER_THAN_CHEAPEST_MATCHING">Ask me if the agent picks a pricier option</option>
          <option value="NONE">No rule</option>
        </select>

        {problems.map((p) => (
          <div className="error" key={p}>
            {p}
          </div>
        ))}
        <div className="actions">
          <button type="submit">Review</button>
          <Link href="/mandates">Cancel</Link>
        </div>
      </form>
    </>
  );
}
