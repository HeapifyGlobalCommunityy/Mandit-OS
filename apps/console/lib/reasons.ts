/**
 * Plain-language step-up reasons for the confirmation screen. Team 5's explanation templates
 * (modules/05 section 7) will replace this table; until then unknown codes are shown as codes.
 */
import { type Currency, formatMinor } from "./money";

type Params = Record<string, unknown>;

export function reasonText(code: string, params: Params, currency: Currency): string {
  const money = (key: string) => (typeof params[key] === "number" ? formatMinor(params[key] as number, currency) : "?");
  switch (code) {
    case "ABOVE_APPROVAL_THRESHOLD":
      return `The total is above ${money("threshold_minor")}, the amount you asked to approve yourself.`;
    case "PRICIER_ALTERNATIVE_CHOSEN":
      return `The agent chose an option that costs ${money("difference_minor")} more than the cheapest matching one.`;
    case "NEW_MERCHANT_FOR_USER":
      return "You have not bought from this merchant through Mandit before.";
    case "TRUST_SCORE_MEDIUM":
      return "Some of the facts the agent relied on could not be fully verified.";
    case "SITE_RISK_MEDIUM":
      return "The merchant's site showed some risk signals.";
    default:
      return code.replace(/_/g, " ").toLowerCase();
  }
}
