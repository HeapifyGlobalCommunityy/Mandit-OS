import type { Metadata } from "next";
import type { ReactNode } from "react";

import { Nav } from "./nav";
import "./globals.css";

export const metadata: Metadata = {
  title: "Mandit OS console",
  description: "Mandates, approvals and audit for agent payments (synthetic data only)",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>
        <header className="top">
          <div className="brand">
            Mandit <span>console</span>
          </div>
          <Nav />
        </header>
        <div className="banner">Research prototype: synthetic users, merchants and payment rails only.</div>
        <main>{children}</main>
      </body>
    </html>
  );
}
