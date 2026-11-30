import "./globals.css";
import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "Chimera — Adversarial Assurance for LLM Apps",
  description: "Continuous red-team scanning, adjudication and regression tracking for AI applications.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
