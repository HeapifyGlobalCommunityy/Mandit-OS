/**
 * JSON Canonicalization Scheme (RFC 8785) for the values a mandate contains: objects, arrays,
 * strings, booleans, null and safe integers. Object members are sorted by UTF-16 code units
 * (JavaScript's default string order, as RFC 8785 section 3.2.3 requires) and strings use
 * JSON.stringify escaping, which is what RFC 8785 specifies. Non-integer numbers are refused:
 * amounts are integers in minor units, so a float here is a bug.
 */
export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

export function canonicalize(value: Json): string {
  if (value === null || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new Error(`Refusing non-integer number ${value}`);
    return JSON.stringify(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys
    .filter((k) => value[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalize(value[k] as Json)}`)
    .join(",")}}`;
}
