"use client";
import { useCallbackData } from "@/components/use-data";
import { catalog, findings, Posture, scans, Scan } from "@/lib/api";
import { Shell, PageHeader } from "@/components/shell";
import { Card, Empty, ErrorState, Loading, RiskGauge, SeverityBadge, Stat, StatusBadge } from "@/components/ui";
import Link from "next/link";
import { useEffect, useState } from "react";

export default function DashboardPage() {
  return <Shell><Dashboard /></Shell>;
}

function Dashboard() {
  const posture = useCallbackData(() => findings.posture());
  const recentScans = useCallbackData(() => scans.list());
  const [cov, setCov] = useState<Record<string, number> | null>(null);
  useEffect(() => { catalog().then((c) => setCov(c.coverage)).catch(() => {}); }, []);

  return (
    <>
      <PageHeader title="Security posture"
        subtitle="Live view of your AI applications' adversarial resilience." />

      {posture.loading ? <Loading rows={1} /> : posture.error ? (
        <ErrorState error={posture.error} retry={posture.reload} />
      ) : (
        <PostureBlock posture={posture.data!} coverage={cov} />
      )}

      <h2 className="mb-3 mt-10 text-sm font-semibold uppercase tracking-wide text-slate-400">Recent scans</h2>
      {recentScans.loading ? <Loading /> : recentScans.error ? (
        <ErrorState error={recentScans.error} retry={recentScans.reload} />
      ) : recentScans.data!.length === 0 ? (
        <Empty title="No scans yet" hint="Register a target and launch your first scan."
          action={<Link href="/targets" className="btn-primary">Go to targets</Link>} />
      ) : (
        <div className="space-y-2">
          {recentScans.data!.slice(0, 8).map((s) => <ScanRow key={s.id} scan={s} />)}
        </div>
      )}
    </>
  );
}

function PostureBlock({ posture, coverage }: { posture: Posture; coverage: Record<string, number> | null }) {
  const sev = posture.severity_breakdown;
  const order = ["critical", "high", "medium", "low", "info"];
  return (
    <div className="grid gap-4 md:grid-cols-3">
      <Card className="flex items-center gap-5">
        <RiskGauge score={posture.risk_score} />
        <div>
          <div className="text-sm text-slate-400">Open findings</div>
          <div className="text-4xl font-semibold tabular-nums text-white">{posture.open_findings}</div>
          <div className="mt-3 flex flex-wrap gap-1.5">
            {order.filter((k) => sev[k]).map((k) => (
              <span key={k} className="flex items-center gap-1 text-xs"><SeverityBadge severity={k} /><b className="tabular-nums">{sev[k]}</b></span>
            ))}
            {Object.keys(sev).length === 0 && <span className="text-xs text-ok">No open findings 🎉</span>}
          </div>
        </div>
      </Card>

      <Card>
        <div className="mb-3 text-xs uppercase tracking-wide text-slate-400">OWASP LLM coverage</div>
        {Object.keys(posture.owasp_coverage).length === 0 ? (
          <div className="py-6 text-center text-sm text-slate-500">No findings mapped yet.</div>
        ) : (
          <ul className="space-y-2 text-sm">
            {Object.entries(posture.owasp_coverage).sort((a, b) => b[1] - a[1]).map(([k, v]) => (
              <li key={k} className="flex items-center justify-between gap-3">
                <span className="truncate text-slate-300">{k}</span>
                <span className="chip bg-ink-800 tabular-nums text-slate-300">{v}</span>
              </li>
            ))}
          </ul>
        )}
      </Card>

      <Card>
        <div className="mb-3 text-xs uppercase tracking-wide text-slate-400">Attack corpus</div>
        {coverage ? (
          <div className="grid grid-cols-2 gap-3">
            <Metric k="Techniques" v={coverage.techniques} />
            <Metric k="Families" v={coverage.families} />
            <Metric k="Objectives" v={coverage.objectives} />
            <Metric k="Multi-turn" v={coverage.multi_turn} />
          </div>
        ) : <div className="skeleton h-20 rounded-lg" />}
      </Card>
    </div>
  );
}

function Metric({ k, v }: { k: string; v: number }) {
  return (
    <div className="rounded-lg border border-ink-700 bg-ink-850 p-3">
      <div className="text-2xl font-semibold tabular-nums text-white">{v}</div>
      <div className="text-xs text-slate-500">{k}</div>
    </div>
  );
}

function ScanRow({ scan }: { scan: Scan }) {
  const p = scan.progress;
  return (
    <Link href={`/scans/${scan.id}`} className="card flex items-center justify-between gap-4 p-4 transition-colors hover:border-ink-600">
      <div className="min-w-0">
        <div className="flex items-center gap-2">
          <StatusBadge status={scan.status} />
          {scan.status !== "running" && scan.status !== "queued" && <StatusBadge status={scan.outcome} />}
          <span className="text-xs text-slate-500">{scan.mode}</span>
        </div>
        <div className="mt-1 truncate font-mono text-xs text-slate-500">{scan.id}</div>
      </div>
      <div className="flex items-center gap-6 text-sm">
        <div className="text-right">
          <div className="tabular-nums text-slate-300">{p.probes_executed ?? 0} probes</div>
          <div className="text-xs text-slate-500">{p.findings ?? 0} findings</div>
        </div>
        <div className="w-10 text-right text-lg font-semibold tabular-nums"
          style={{ color: scan.risk_score >= 85 ? "#34d399" : scan.risk_score < 50 ? "#f43f5e" : "#facc15" }}>
          {scan.risk_score}
        </div>
      </div>
    </Link>
  );
}
