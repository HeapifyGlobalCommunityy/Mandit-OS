"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";

const LINKS = [
  ["/mandates", "Mandates"],
  ["/settings/keys", "Signing key"],
  ["/audit", "Audit"],
] as const;

export function Nav() {
  const path = usePathname();
  const router = useRouter();
  if (path === "/login") return null;
  async function logout() {
    await fetch("/api/session", { method: "DELETE" });
    router.replace("/login");
  }
  return (
    <nav>
      {LINKS.map(([href, label]) => (
        <Link key={href} href={href} className={path.startsWith(href) ? "active" : undefined}>
          {label}
        </Link>
      ))}
      <button type="button" className="link" onClick={logout}>
        Log out
      </button>
    </nav>
  );
}
