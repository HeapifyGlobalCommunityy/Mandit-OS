"use client";

import Link from "next/link";

import { useUser } from "@/lib/session";

export default function AuditPage() {
  const user = useUser();
  if (!user) return null;
  return (
    <>
      <h1>Audit</h1>
      <p className="lead">Transaction timelines, explanations, chain verification and replay.</p>
      <div className="notice">
        <strong>Not available yet.</strong> The evidence API exists (Team 5: hash chain, verification, replay,
        explanations; modules/05 sections 6 to 8), but these views are not connected to it. This page will not show
        unverified data as if it were evidence.
      </div>
      <div className="panel">
        <h2 style={{ marginTop: 0 }}>Planned views (modules/05 section 8)</h2>
        <table>
          <tbody>
            <tr>
              <td className="mono">/audit</td>
              <td>Transactions with outcome and chain-status badges</td>
            </tr>
            <tr>
              <td className="mono">/audit/[transaction_id]</td>
              <td>
                Lifecycle timeline from mandate to payment, the node where an attack was stopped, explanation, Replay
                and evidence bundle download
              </td>
            </tr>
            <tr>
              <td className="mono">/audit/ledger</td>
              <td>Global chain verification and head hash</td>
            </tr>
          </tbody>
        </table>
        <p className="hint">
          Meanwhile, your mandates and their status are on <Link href="/mandates">Mandates</Link>.
        </p>
      </div>
    </>
  );
}
