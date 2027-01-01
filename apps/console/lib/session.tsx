"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";

import { call } from "./api";

export interface User {
  user_id: string;
  username: string;
  display_name: string;
}

/** The logged-in user, or a redirect to /login. */
export function useUser(): User | null {
  const router = useRouter();
  const [user, setUser] = useState<User | null>(null);
  useEffect(() => {
    call<{ user: User }>("/api/session")
      .then((r) => setUser(r.user))
      .catch(() => router.replace(`/login?next=${encodeURIComponent(location.pathname)}`));
  }, [router]);
  return user;
}
