"use client";
// App shell: the authenticated chrome (sidebar + top bar). Redirects to /login
// when there is no session, and loads the current principal for the top bar.
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { auth, Me, tokens } from "@/lib/api";
import { NavLink, Spinner } from "./ui";

const NAV = [
  { href: "/", label: "Dashboard" },
  { href: "/targets", label: "Targets" },
  { href: "/scans", label: "Scans" },
  { href: "/findings", label: "Findings" },
];

export function Shell({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const pathname = usePathname();
  const [me, setMe] = useState<Me | null>(null);
  const [ready, setReady] = useState(false);

  useEffect(() => {
    if (!tokens.access) { router.replace("/login"); return; }
    auth.me().then(setMe).catch(() => { tokens.clear(); router.replace("/login"); }).finally(() => setReady(true));
  }, [router]);

  if (!ready) return <div className="grid h-screen place-items-center text-slate-500"><Spinner /></div>;

  return (
    <div className="flex min-h-screen">
      <aside className="hidden w-60 shrink-0 flex-col border-r border-ink-800 bg-ink-900/50 p-4 md:flex">
        <div className="mb-8 flex items-center gap-2 px-2">
          <div className="grid h-8 w-8 place-items-center rounded-lg bg-accent font-bold text-white">χ</div>
          <div className="text-lg font-semibold tracking-tight text-white">Chimera</div>
        </div>
        <nav className="flex flex-col gap-1">
          {NAV.map((n) => (
            <NavLink key={n.href} href={n.href} label={n.label}
              active={n.href === "/" ? pathname === "/" : pathname.startsWith(n.href)} />
          ))}
        </nav>
        <div className="mt-auto space-y-2 px-2 text-xs text-slate-500">
          <div className="truncate">{me?.email}</div>
          <div className="chip bg-ink-800 text-slate-400">{me?.role}</div>
          <button className="btn-ghost w-full" onClick={() => { auth.logout(); router.replace("/login"); }}>
            Sign out
          </button>
        </div>
      </aside>
      <main className="flex-1 overflow-x-hidden">
        <div className="mx-auto max-w-6xl px-5 py-8">{children}</div>
      </main>
    </div>
  );
}

export function PageHeader({ title, subtitle, action }: { title: string; subtitle?: string; action?: React.ReactNode }) {
  return (
    <div className="mb-6 flex items-start justify-between gap-4">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-white">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-slate-400">{subtitle}</p>}
      </div>
      {action}
    </div>
  );
}
