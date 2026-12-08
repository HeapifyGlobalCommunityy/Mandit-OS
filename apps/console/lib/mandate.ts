/**
 * Intent Mandate v1 (schemas/mandate.v1.json, modules/01 section 5): build, digest and sign.
 *
 * The signed bytes are SHA-256(JCS(mandate without "signature")). The signature is ECDSA P-256
 * over those 32 bytes (WebCrypto hashes them again with SHA-256, exactly as the server's
 * verify does), as the raw 64-byte r||s, base64url.
 */
import { b64urlEncode, hex } from "./b64url";
import { canonicalize, type Json } from "./jcs";
import type { Currency } from "./money";
import { ulid } from "./ulid";

export type PaymentMethod = "CARD_TOKEN" | "UPI_INTENT";
export type SelectionRule = "NONE" | "CONFIRM_IF_PRICIER_THAN_CHEAPEST_MATCHING";

export interface Constraints {
  allowed_merchants: string[];
  allowed_domains: string[];
  allowed_categories: string[];
  currency: Currency;
  max_amount_per_txn_minor: number;
  max_amount_total_minor: number;
  max_txn_count: number;
  approval_threshold_minor: number;
  payment_methods: PaymentMethod[];
  require_refund_policy: boolean;
  min_returns_window_days: number;
  max_delivery_days: number;
  forbidden_line_types: string[];
  selection_rule: SelectionRule;
}

export interface UnsignedMandate {
  mandate_id: string;
  version: 1;
  supersedes: null;
  user_id: string;
  agent_id: string;
  agent_key_thumbprint: string;
  task_description: string;
  constraints: Constraints;
  not_before: string;
  expires_at: string;
  nonce: string;
}

export interface SignedMandate extends UnsignedMandate {
  signature: { alg: "ES256"; key_id: string; signed_digest: string; value: string };
}

/** ISO 8601 with exactly three fractional digits and Z, as the schema's pattern requires. */
export function timestamp(date: Date): string {
  return date.toISOString();
}

export function newMandateId(): string {
  return `man_${ulid()}`;
}

export function newNonce(): string {
  const bytes = new Uint8Array(18);
  crypto.getRandomValues(bytes);
  return b64urlEncode(bytes);
}

/** Problems the server would also refuse, reported before anything is signed. */
export function validate(m: UnsignedMandate): string[] {
  const c = m.constraints;
  const problems: string[] = [];
  if (!m.task_description.trim()) problems.push("Describe the task.");
  if (!/^agt_[A-Za-z0-9_-]{1,64}$/.test(m.agent_id)) problems.push("Choose an agent.");
  if (!/^[A-Za-z0-9_-]{43}$/.test(m.agent_key_thumbprint)) problems.push("The agent has no active key.");
  if (c.allowed_merchants.length === 0) problems.push("Choose at least one merchant.");
  if (c.allowed_categories.length === 0) problems.push("Enter at least one category.");
  if (c.payment_methods.length === 0) problems.push("Choose at least one payment method.");
  if (c.max_amount_per_txn_minor <= 0) problems.push("The per-purchase limit must be above zero.");
  if (c.max_amount_total_minor < c.max_amount_per_txn_minor)
    problems.push("The total limit cannot be below the per-purchase limit.");
  if (c.approval_threshold_minor > c.max_amount_per_txn_minor)
    problems.push("The approval threshold cannot be above the per-purchase limit.");
  if (c.max_txn_count < 1) problems.push("Allow at least one purchase.");
  if (new Date(m.expires_at) <= new Date(m.not_before)) problems.push("The expiry must be later than the start.");
  return problems;
}

export async function digest(m: UnsignedMandate): Promise<{ canonical: string; bytes: Uint8Array<ArrayBuffer> }> {
  const canonical = canonicalize(m as unknown as Json);
  const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical)));
  return { canonical, bytes };
}

export async function sign(m: UnsignedMandate, privateKey: CryptoKey, keyId: string): Promise<SignedMandate> {
  const { bytes } = await digest(m);
  const signature = new Uint8Array(
    await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, bytes),
  );
  return {
    ...m,
    signature: { alg: "ES256", key_id: keyId, signed_digest: `sha256:${hex(bytes)}`, value: b64urlEncode(signature) },
  };
}

/** Confirmation approval: ES256 over the UTF-8 bytes of the challenge string (REFERENCE 7.4). */
export async function signChallenge(challenge: string, privateKey: CryptoKey): Promise<string> {
  const signature = new Uint8Array(
    await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, new TextEncoder().encode(challenge)),
  );
  return b64urlEncode(signature);
}
