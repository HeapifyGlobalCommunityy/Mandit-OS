"use client";

import { useRouter, useSearchParams } from "next/navigation";
import { type FormEvent, Suspense, useState } from "react";

import { ApiError, call } from "@/lib/api";

function LoginForm() {
  const router = useRouter();
  const next = useSearchParams().get("next");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    setBusy(true);
    setError("");
    try {
      await call("/api/session", {
        method: "POST",
        body: { username: form.get("username"), password: form.get("password") },
      });
      router.replace(next && next.startsWith("/") && !next.startsWith("//") ? next : "/");
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Login failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="panel" onSubmit={submit} style={{ maxWidth: 420 }}>
      <label htmlFor="username">User name</label>
      <input id="username" name="username" type="text" autoComplete="username" required />
      <label htmlFor="password">Password</label>
      <input id="password" name="password" type="password" autoComplete="current-password" required />
      {error && <div className="error">{error}</div>}
      <div className="actions">
        <button type="submit" disabled={busy}>
          {busy ? "Logging in…" : "Log in"}
        </button>
      </div>
      <p className="hint">Synthetic users are created by scripts/seed.py, which prints the password once.</p>
    </form>
  );
}

export default function LoginPage() {
  return (
    <>
      <h1>Log in</h1>
      <p className="lead">The console lets you delegate spending to an agent, approve purchases and audit them.</p>
      <Suspense>
        <LoginForm />
      </Suspense>
    </>
  );
}
