/**
 * Amounts are typed in major units ("64,999.50") and signed in minor units (6499950), with exact
 * decimal arithmetic: no floating point ever touches an amount (modules/01 section 8, UX 1).
 */
export type Currency = "INR" | "USD";
const DECIMALS: Record<Currency, number> = { INR: 2, USD: 2 };

export function toMinor(input: string, currency: Currency): number {
  const text = input.trim().replace(/[,\s_]/g, "");
  const places = DECIMALS[currency];
  const match = new RegExp(`^(\\d{1,16})(?:\\.(\\d{1,${places}}))?$`).exec(text);
  if (!match) throw new Error(`Enter an amount like 64999 or 64999.50 (at most ${places} decimals)`);
  const whole = BigInt(match[1] ?? "0");
  const fraction = BigInt((match[2] ?? "").padEnd(places, "0") || "0");
  const minor = whole * 10n ** BigInt(places) + fraction;
  if (minor > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("Amount is too large");
  return Number(minor);
}

export function formatMinor(minor: number, currency: Currency): string {
  const places = DECIMALS[currency];
  const negative = minor < 0;
  const digits = BigInt(Math.abs(minor)).toString().padStart(places + 1, "0");
  const whole = digits.slice(0, -places);
  const fraction = digits.slice(-places);
  const grouped =
    currency === "INR"
      ? whole.replace(/(\d)(?=(\d\d)+\d$)/g, "$1,") // Indian grouping: 1,45,000
      : whole.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  const symbol = currency === "INR" ? "₹" : "$";
  return `${negative ? "-" : ""}${symbol}${grouped}.${fraction}`;
}
