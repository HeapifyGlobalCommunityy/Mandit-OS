"use client";

import Link from "next/link";
import { useEffect, useState } from "react";

import { loadKey } from "@/lib/keystore";
import { useUser } from "@/lib/session";

export default function Home() {
  const user = useUser();
  const [hasKey, setHasKey] = useState<boolean | null>(null);
  useEffect(() => {
    if (user) loadKey(user.user_id).then((k) => setHasKey(Boolean(k)));
  }, [user]);
  if (!user) return null;
  return (
    <>
      <h1>Hello, {user.display_name}</h1>
      <p className="lead">Your agent can only spend within mandates you sign here.</p>
      {hasKey === false && (
        <div className="notice">
          This browser has no signing key for you yet. <Link href="/settings/keys">Create one</Link> before signing a
          mandate.
        </div>
      )}
      <div className="cards">
        <Link className="card" href="/mandates/new">
          <h3>New mandate</h3>
          <p>Choose an agent, merchants and limits, review the exact text, and sign it.</p>
        </Link>
        <Link className="card" href="/mandates">
          <h3>Your mandates</h3>
          <p>Status, remaining amount and expiry. Revoke one at any time.</p>
        </Link>
        <Link className="card" href="/settings/keys">
          <h3>Signing key</h3>
          <p>The key in this browser that signs your mandates and approvals.</p>
        </Link>
        <Link className="card" href="/audit">
          <h3>Audit</h3>
          <p>Transaction timelines and evidence (waiting for the evidence ledger).</p>
        </Link>
      </div>
    </>
  );
}
