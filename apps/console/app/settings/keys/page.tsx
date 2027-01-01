"use client";

import { useEffect, useState } from "react";

import { ApiError, core } from "@/lib/api";
import { type StoredKey, generateKeyPair, loadKey, saveKey } from "@/lib/keystore";
import { useUser } from "@/lib/session";

export default function KeysPage() {
  const user = useUser();
  const [key, setKey] = useState<StoredKey | null | undefined>(undefined);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (user) loadKey(user.user_id).then((k) => setKey(k ?? null));
  }, [user]);

  async function create() {
    if (!user) return;
    setBusy(true);
    setError("");
    try {
      const { privateKey, publicJwk } = await generateKeyPair();
      const registered = await core<{ key_id: string; created_at: string }>("v1/users/me/keys", {
        method: "POST",
        body: { public_key: publicJwk },
      });
      const stored = { userId: user.user_id, keyId: registered.key_id, privateKey, publicJwk, createdAt: registered.created_at };
      await saveKey(stored);
      setKey(stored);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : `Could not create the key: ${String(e)}`);
    } finally {
      setBusy(false);
    }
  }

  if (!user || key === undefined) return null;
  return (
    <>
      <h1>Signing key</h1>
      <p className="lead">
        Mandates and approvals are signed in this browser with an ECDSA P-256 key. The private key cannot be exported,
        even by this page; only the public key is sent to Mandit.
      </p>
      <div className="panel">
        {key ? (
          <dl className="facts">
            <dt>Key id</dt>
            <dd className="mono">{key.keyId}</dd>
            <dt>Algorithm</dt>
            <dd>ES256 (P-256), private key non-extractable</dd>
            <dt>Registered</dt>
            <dd>{new Date(key.createdAt).toLocaleString()}</dd>
            <dt>Public key x</dt>
            <dd className="mono">{key.publicJwk.x}</dd>
          </dl>
        ) : (
          <p>This browser has no signing key for {user.display_name}.</p>
        )}
        {error && <div className="error">{error}</div>}
        <div className="actions">
          <button type="button" onClick={create} disabled={busy} className={key ? "secondary" : undefined}>
            {busy ? "Creating…" : key ? "Replace with a new key" : "Create and register a key"}
          </button>
        </div>
        <p className="hint">
          Clearing this site&apos;s data deletes the private key. Mandates already signed stay valid; sign new ones
          with a new key.
        </p>
      </div>
    </>
  );
}
