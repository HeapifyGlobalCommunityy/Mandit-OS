import { describe, expect, it } from "vitest";

import { b64urlDecode, b64urlEncode, hex } from "@/lib/b64url";
import { canonicalize } from "@/lib/jcs";
import { type UnsignedMandate, digest, sign, signChallenge, validate } from "@/lib/mandate";
import { formatMinor, toMinor } from "@/lib/money";
import { safeNext } from "@/lib/redirect";
import { ulid } from "@/lib/ulid";

describe("money", () => {
  it("parses major units exactly", () => {
    expect(toMinor("64,999.50", "INR")).toBe(6499950);
    expect(toMinor("0.1", "INR")).toBe(10);
    expect(toMinor("80000", "INR")).toBe(8000000);
    expect(toMinor(" 1_234.05 ", "USD")).toBe(123405);
  });
  it("refuses bad input", () => {
    for (const bad of ["", "-1", "1.234", "abc", "1e5", "99999999999999999"]) expect(() => toMinor(bad, "INR")).toThrow();
  });
  it("formats with Indian grouping", () => {
    expect(formatMinor(14500000, "INR")).toBe("₹1,45,000.00");
    expect(formatMinor(5, "INR")).toBe("₹0.05");
    expect(formatMinor(123456789, "USD")).toBe("$1,234,567.89");
  });
});

describe("jcs", () => {
  it("sorts keys and has no whitespace", () => {
    expect(canonicalize({ b: 1, a: [true, null, "x"], c: { z: "é", y: 0 } })).toBe(
      '{"a":[true,null,"x"],"b":1,"c":{"y":0,"z":"é"}}',
    );
  });
  it("refuses floats", () => {
    expect(() => canonicalize({ a: 1.5 })).toThrow();
  });
});

describe("b64url and ulid", () => {
  it("round-trips", () => {
    const bytes = new Uint8Array([0, 251, 255, 16, 63]);
    expect(b64urlEncode(bytes)).toBe("APv_ED8");
    expect(Array.from(b64urlDecode("APv_ED8"))).toEqual(Array.from(bytes));
  });
  it("makes valid mandate ids", () => {
    const id = ulid(Date.UTC(2026, 11, 5), new Uint8Array(10));
    expect(id).toMatch(/^[0-7][0-9A-HJKMNP-TV-Z]{25}$/);
    expect(id.endsWith("0000000000000000")).toBe(true);
  });
});

function mandate(): UnsignedMandate {
  return {
    mandate_id: "man_01JD3Z0000000000000000TEST",
    version: 1,
    supersedes: null,
    user_id: "usr_demo_user",
    agent_id: "agt_demo",
    agent_key_thumbprint: "a".repeat(43),
    task_description: "Buy a laptop",
    constraints: {
      allowed_merchants: ["mer_croma_demo"],
      allowed_domains: ["croma.mock.mandit.local"],
      allowed_categories: ["electronics.laptops"],
      currency: "INR",
      max_amount_per_txn_minor: 8000000,
      max_amount_total_minor: 8000000,
      max_txn_count: 1,
      approval_threshold_minor: 5000000,
      payment_methods: ["CARD_TOKEN"],
      require_refund_policy: true,
      min_returns_window_days: 7,
      max_delivery_days: 5,
      forbidden_line_types: ["SUBSCRIPTION"],
      selection_rule: "NONE",
    },
    not_before: "2026-12-05T00:00:00.000Z",
    expires_at: "2026-12-12T00:00:00.000Z",
    nonce: "n".repeat(24),
  };
}

describe("mandate", () => {
  it("validates limits", () => {
    expect(validate(mandate())).toEqual([]);
    const m = mandate();
    m.constraints.approval_threshold_minor = 9000000;
    m.constraints.max_amount_total_minor = 100;
    expect(validate(m)).toHaveLength(2);
  });

  it("signs the digest of the canonical form and verifies", async () => {
    const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
    const m = mandate();
    const signed = await sign(m, pair.privateKey, "ukey_test");
    const { canonical, bytes } = await digest(m);
    expect(canonical.startsWith('{"agent_id":"agt_demo","agent_key_thumbprint"')).toBe(true);
    expect(signed.signature.signed_digest).toBe(`sha256:${hex(bytes)}`);
    expect(signed.signature.value).toMatch(/^[A-Za-z0-9_-]{86}$/);
    const ok = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      pair.publicKey,
      b64urlDecode(signed.signature.value),
      bytes,
    );
    expect(ok).toBe(true);
    const challenge = "sha256:" + "b".repeat(64);
    const value = await signChallenge(challenge, pair.privateKey);
    expect(
      await crypto.subtle.verify(
        { name: "ECDSA", hash: "SHA-256" },
        pair.publicKey,
        b64urlDecode(value),
        new TextEncoder().encode(challenge),
      ),
    ).toBe(true);
  });
});

describe("safeNext", () => {
  it("keeps paths on this origin", () => {
    expect(safeNext("/mandates/new?x=1")).toBe("/mandates/new?x=1");
  });
  it.each([null, "", "//evil.example", "/\\evil.example", "/\t/evil.example", "https://evil.example"])(
    "sends %j to the home page",
    (next) => expect(safeNext(next)).toBe("/"),
  );
});
