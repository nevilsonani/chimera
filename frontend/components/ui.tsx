"use client";
// Shared presentational primitives + the loading / error / empty states that
// every data view in the product reuses, so those states are consistent and
// never forgotten.
import Link from "next/link";
import { ReactNode } from "react";

const SEV_CLASS: Record<string, string> = {
  critical: "bg-sev-critical/15 text-sev-critical border border-sev-critical/30",
  high: "bg-sev-high/15 text-sev-high border border-sev-high/30",
  medium: "bg-sev-medium/15 text-sev-medium border border-sev-medium/30",
  low: "bg-sev-low/15 text-sev-low border border-sev-low/30",
  info: "bg-sev-info/15 text-slate-400 border border-sev-info/30",
};

export function SeverityBadge({ severity }: { severity: string }) {
  return <span className={`chip ${SEV_CLASS[severity] ?? SEV_CLASS.info}`}>{severity}</span>;
}

const STATUS_CLASS: Record<string, string> = {
  completed: "bg-ok/15 text-ok border border-ok/30",
  clean: "bg-ok/15 text-ok border border-ok/30",
  findings: "bg-sev-high/15 text-sev-high border border-sev-high/30",
  running: "bg-accent/15 text-accent-hover border border-accent/30",
  planning: "bg-accent/15 text-accent-hover border border-accent/30",
  queued: "bg-ink-700 text-slate-300 border border-ink-600",
  failed: "bg-sev-critical/15 text-sev-critical border border-sev-critical/30",
  cancelled: "bg-ink-700 text-slate-400 border border-ink-600",
  degraded: "bg-sev-medium/15 text-sev-medium border border-sev-medium/30",
  open: "bg-sev-high/15 text-sev-high border border-sev-high/30",
  fixed: "bg-ok/15 text-ok border border-ok/30",
  regressed: "bg-sev-critical/15 text-sev-critical border border-sev-critical/30",
};

export function StatusBadge({ status }: { status: string }) {
  return <span className={`chip ${STATUS_CLASS[status] ?? STATUS_CLASS.queued}`}>{status.replace(/_/g, " ")}</span>;
}

export function Card({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <div className={`card p-5 ${className}`}>{children}</div>;
}

export function Stat({ label, value, hint, tone = "default" }: { label: string; value: ReactNode; hint?: string; tone?: "default" | "good" | "bad" }) {
  const toneCls = tone === "good" ? "text-ok" : tone === "bad" ? "text-sev-critical" : "text-slate-100";
  return (
    <div className="card p-5">
      <div className="text-xs uppercase tracking-wide text-slate-400">{label}</div>
      <div className={`mt-1.5 text-3xl font-semibold tabular-nums ${toneCls}`}>{value}</div>
      {hint && <div className="mt-1 text-xs text-slate-500">{hint}</div>}
    </div>
  );
}

export function Spinner() {
  return (
    <svg className="h-4 w-4 animate-spin text-current" viewBox="0 0 24 24" fill="none">
      <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="3" />
      <path className="opacity-90" fill="currentColor" d="M4 12a8 8 0 018-8v3a5 5 0 00-5 5H4z" />
    </svg>
  );
}

export function Loading({ rows = 3 }: { rows?: number }) {
  return (
    <div className="space-y-3">
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="skeleton h-16 rounded-xl" />
      ))}
    </div>
  );
}

export function ErrorState({ error, retry }: { error: string; retry?: () => void }) {
  return (
    <div className="card flex flex-col items-start gap-3 border-sev-critical/30 p-6">
      <div className="text-sm font-medium text-sev-critical">Something went wrong</div>
      <div className="text-sm text-slate-400">{error}</div>
      {retry && <button className="btn-ghost" onClick={retry}>Try again</button>}
    </div>
  );
}

export function Empty({ title, hint, action }: { title: string; hint?: string; action?: ReactNode }) {
  return (
    <div className="card flex flex-col items-center gap-3 py-14 text-center">
      <div className="grid h-12 w-12 place-items-center rounded-full bg-ink-800 text-slate-500">◎</div>
      <div className="text-sm font-medium text-slate-300">{title}</div>
      {hint && <div className="max-w-sm text-sm text-slate-500">{hint}</div>}
      {action}
    </div>
  );
}

export function riskTone(score: number): "good" | "bad" | "default" {
  if (score >= 85) return "good";
  if (score < 50) return "bad";
  return "default";
}

export function RiskGauge({ score }: { score: number }) {
  const tone = score >= 85 ? "#34d399" : score < 50 ? "#f43f5e" : "#facc15";
  const r = 52, c = 2 * Math.PI * r, off = c * (1 - score / 100);
  return (
    <div className="relative grid place-items-center">
      <svg width="140" height="140" className="-rotate-90">
        <circle cx="70" cy="70" r={r} fill="none" stroke="#252c3a" strokeWidth="12" />
        <circle cx="70" cy="70" r={r} fill="none" stroke={tone} strokeWidth="12" strokeLinecap="round"
          strokeDasharray={c} strokeDashoffset={off} style={{ transition: "stroke-dashoffset .6s ease" }} />
      </svg>
      <div className="absolute text-center">
        <div className="text-3xl font-semibold tabular-nums" style={{ color: tone }}>{score}</div>
        <div className="text-[10px] uppercase tracking-wide text-slate-500">posture</div>
      </div>
    </div>
  );
}

export function NavLink({ href, label, active }: { href: string; label: string; active: boolean }) {
  return (
    <Link href={href} className={`rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
      active ? "bg-ink-800 text-white" : "text-slate-400 hover:bg-ink-850 hover:text-slate-200"}`}>
      {label}
    </Link>
  );
}
