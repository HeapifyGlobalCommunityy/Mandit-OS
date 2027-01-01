"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";

import { ApiError, core } from "@/lib/api";
import { formatMinor } from "@/lib/money";
import { useUser } from "@/lib/session";

interface Row {
  mandate_id: string;
  agent_id: string;
  status: string;
  expires_at: string;
  remaining_minor: number;
}

export default function MandatesPage() {
  const user = useUser();
  const [rows, setRows] = useState<Row[] | null>(null);
  const [error, setError] = useState("");

  const load = useCallback(() => {
    core<{ items: Row[] }>("v1/mandates")
      .then((r) => setRows(r.items))
      .catch((e) => setError(e instanceof ApiError ? e.message : String(e)));
  }, []);
  useEffect(() => {
    if (user) load();
  }, [user, load]);

  if (!user) return null;
  return (
    <>
      <div className="actions" style={{ justifyContent: "space-between", marginTop: 0 }}>
        <div>
          <h1>Mandates</h1>
          <p className="lead">What your agents may buy. Only the constraints you signed are enforced.</p>
        </div>
        <Link href="/mandates/new">
          <button type="button">New mandate</button>
        </Link>
      </div>
      {error && <div className="error">{error}</div>}
      <div className="panel">
        {rows === null ? (
          <p>Loading…</p>
        ) : rows.length === 0 ? (
          <p>
            No mandates yet. <Link href="/mandates/new">Create one</Link>.
          </p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Mandate</th>
                <th>Agent</th>
                <th>Status</th>
                <th>Remaining</th>
                <th>Expires</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.mandate_id}>
                  <td className="mono">
                    <Link href={`/mandates/${r.mandate_id}`}>{r.mandate_id}</Link>
                  </td>
                  <td className="mono">{r.agent_id}</td>
                  <td>
                    <span className={`badge ${r.status}`}>{r.status}</span>
                  </td>
                  <td>{formatMinor(r.remaining_minor, "INR")}</td>
                  <td>{new Date(r.expires_at).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </>
  );
}
