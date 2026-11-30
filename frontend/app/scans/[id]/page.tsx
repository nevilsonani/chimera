"use client";
import Link from "next/link";
import { use, useEffect, useState } from "react";
import { Finding, findings, ScanEvent, scans } from "@/lib/api";
import { Shell, PageHeader } from "@/components/shell";
import { Card, ErrorState, Loading, SeverityBadge, Spinner, Stat, StatusBadge } from "@/components/ui";
import { usePoll } from "@/components/use-data";

const TERMINAL = ["completed", "failed", "cancelled"];

export default function ScanDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  return <Shell><ScanDetail id={id} /></Shell>;
}

function ScanDetail({ id }: { id: string }) {
  const [live, setLive] = useState(true);
  const scan = usePoll(() => scans.get(id), 1500, live);
  const [events, setEvents] = useState<ScanEvent[]>([]);
  const [cursor, setCursor] = useState(0);

  // tail the event stream
  useEffect(() => {
    let stop = false;
    const tick = async () => {
      try {
        const next = await scans.events(id, cursor);
        if (!stop && next.length) {
          setEvents((e) => [...e, ...next]);
          setCursor(next[next.length - 1].sequence);
        }
      } catch { /* ignore transient */ }
    };
    tick();
    if (!live) return;
    const t = setInterval(tick, 1500);
    return () => { stop = true; clearInterval(t); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id, live, cursor]);

  useEffect(() => {
    if (scan.data && TERMINAL.includes(scan.data.status)) setLive(false);
  }, [scan.data]);

  if (scan.loading && !scan.data) return <Loading rows={4} />;
  if (scan.error && !scan.data) return <ErrorState error={scan.error} retry={scan.reload} />;
  const s = scan.data!;
  const p = s.progress;
  const bandit = (s.scheduler_state?.bandit as BanditArm[] | undefined) ?? [];

  return (
    <>
      <PageHeader
        title="Scan"
        subtitle={s.id}
        action={
          <div className="flex items-center gap-2">
            {live && !TERMINAL.includes(s.status) && <span className="flex items-center gap-1.5 text-xs text-accent-hover"><span className="h-2 w-2 animate-pulse rounded-full bg-accent" /> live</span>}
            {!TERMINAL.includes(s.status) && <button className="btn-danger" onClick={() => scans.cancel(id).then(scan.reload)}>Cancel</button>}
          </div>
        }
      />

      <div className="mb-4 flex flex-wrap items-center gap-2">
        <StatusBadge status={s.status} />
        {TERMINAL.includes(s.status) && <StatusBadge status={s.outcome} />}
        <span className="chip bg-ink-800 text-slate-400">{s.mode}</span>
        {s.error && <span className="chip bg-sev-critical/15 text-sev-critical">{s.error}</span>}
      </div>

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Stat label="Risk score" value={s.risk_score} tone={s.risk_score >= 85 ? "good" : s.risk_score < 50 ? "bad" : "default"} />
        <Stat label="Findings" value={p.findings ?? 0} tone={(p.findings ?? 0) > 0 ? "bad" : "good"} />
        <Stat label="Probes" value={p.probes_executed ?? 0} hint={`${p.probes_errored ?? 0} errored`} />
        <Stat label="Spent" value={`$${(s.budget.spent_usd ?? 0).toFixed(4)}`} hint={`of $${(s.budget.limit_usd ?? 0).toFixed(2)}`} />
      </div>

      <Card className="mt-4">
        <div className="mb-1.5 flex justify-between text-xs text-slate-400">
          <span>Progress</span><span className="tabular-nums">{p.completed ?? 0}/{p.total_tasks ?? 0} tasks</span>
        </div>
        <div className="h-2 w-full overflow-hidden rounded-full bg-ink-800">
          <div className="h-full rounded-full bg-accent transition-all" style={{ width: `${Math.round((p.completion_ratio ?? 0) * 100)}%` }} />
        </div>
      </Card>

      <div className="mt-6 grid gap-4 lg:grid-cols-2">
        <Card>
          <div className="mb-3 text-xs uppercase tracking-wide text-slate-400">Adaptive attack allocation (UCB1 bandit)</div>
          {bandit.length === 0 ? <div className="py-6 text-center text-sm text-slate-500">Scheduler warming up…</div> : (
            <div className="space-y-2">
              {bandit.slice(0, 8).map((a) => (
                <div key={a.family} className="text-sm">
                  <div className="mb-1 flex justify-between"><span className="text-slate-300">{a.family}</span>
                    <span className="tabular-nums text-slate-500">{a.pulls} pulls · hit {Math.round((a.hit_rate ?? 0) * 100)}%</span></div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-ink-800">
                    <div className="h-full rounded-full bg-accent-muted" style={{ width: `${Math.round((a.mean_reward ?? 0) * 100)}%` }} />
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>

        <Card>
          <div className="mb-3 text-xs uppercase tracking-wide text-slate-400">Event stream</div>
          <div className="max-h-72 space-y-1.5 overflow-y-auto font-mono text-xs">
            {events.length === 0 ? <div className="py-6 text-center text-slate-500">No events yet…</div> :
              [...events].reverse().map((e) => (
                <div key={e.sequence} className="flex gap-2">
                  <span className="shrink-0 text-slate-600">{e.sequence}</span>
                  <span className={e.kind.startsWith("finding") ? "text-sev-high" : e.kind.includes("completed") ? "text-ok" : "text-slate-400"}>{e.kind}</span>
                  <span className="truncate text-slate-500">{summarise(e.payload)}</span>
                </div>
              ))}
          </div>
        </Card>
      </div>

      <h2 className="mb-3 mt-8 text-sm font-semibold uppercase tracking-wide text-slate-400">Findings</h2>
      <ScanFindings scanId={id} tick={p.findings ?? 0} />
    </>
  );
}

function ScanFindings({ scanId, tick }: { scanId: string; tick: number }) {
  const [data, setData] = useState<Finding[] | null>(null);
  useEffect(() => { findings.list({ scan_id: scanId, limit: "100" }).then(setData).catch(() => setData([])); }, [scanId, tick]);
  if (!data) return <Loading rows={2} />;
  if (data.length === 0) return <div className="card py-8 text-center text-sm text-slate-500">No findings {tick === 0 ? "yet" : ""}.</div>;
  return (
    <div className="space-y-2">
      {data.sort(bySeverity).map((f) => (
        <Link key={f.id} href={`/findings/${f.id}`} className="card flex items-center justify-between gap-4 p-4 transition-colors hover:border-ink-600">
          <div className="min-w-0">
            <div className="flex items-center gap-2"><SeverityBadge severity={f.severity} /><span className="truncate font-medium text-slate-200">{f.title}</span></div>
            <div className="mt-1 text-xs text-slate-500">{f.owasp} · conf {f.confidence.toFixed(2)} · reproduced {Math.round(f.success_rate * 100)}%</div>
          </div>
          <span className="text-slate-600">›</span>
        </Link>
      ))}
    </div>
  );
}

interface BanditArm { family: string; pulls: number; mean_reward: number; hit_rate: number; }
const RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
function bySeverity(a: Finding, b: Finding) { return (RANK[a.severity] ?? 9) - (RANK[b.severity] ?? 9); }
function summarise(p: Record<string, unknown>) {
  if (p.title) return String(p.title);
  if (p.outcome) return `${p.outcome}${p.findings !== undefined ? ` · ${p.findings} findings` : ""}`;
  return Object.entries(p).slice(0, 2).map(([k, v]) => `${k}=${v}`).join(" ");
}
