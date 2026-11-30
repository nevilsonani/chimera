"use client";
import Link from "next/link";
import { Scan, scans } from "@/lib/api";
import { Shell, PageHeader } from "@/components/shell";
import { Empty, ErrorState, Loading, StatusBadge } from "@/components/ui";
import { useCallbackData } from "@/components/use-data";

export default function ScansPage() {
  return <Shell><ScanList /></Shell>;
}

function ScanList() {
  const list = useCallbackData(() => scans.list());
  return (
    <>
      <PageHeader title="Scans" subtitle="Every adversarial assessment run against your targets." />
      {list.loading ? <Loading /> : list.error ? <ErrorState error={list.error} retry={list.reload} /> :
        list.data!.length === 0 ? <Empty title="No scans yet" hint="Launch a scan from a target."
          action={<Link href="/targets" className="btn-primary">Go to targets</Link>} /> : (
          <div className="space-y-2">{list.data!.map((s) => <Row key={s.id} s={s} />)}</div>
        )}
    </>
  );
}

function Row({ s }: { s: Scan }) {
  const p = s.progress;
  const pct = Math.round((p.completion_ratio ?? 0) * 100);
  return (
    <Link href={`/scans/${s.id}`} className="card block p-4 transition-colors hover:border-ink-600">
      <div className="flex items-center justify-between gap-4">
        <div className="flex items-center gap-2">
          <StatusBadge status={s.status} />
          {["completed", "failed", "cancelled"].includes(s.status) && <StatusBadge status={s.outcome} />}
          <span className="text-xs text-slate-500">{s.mode}</span>
        </div>
        <div className="text-sm tabular-nums text-slate-400">{p.findings ?? 0} findings · risk {s.risk_score}</div>
      </div>
      <div className="mt-3 h-1.5 w-full overflow-hidden rounded-full bg-ink-800">
        <div className="h-full rounded-full bg-accent transition-all" style={{ width: `${pct}%` }} />
      </div>
      <div className="mt-1.5 flex justify-between font-mono text-[11px] text-slate-500">
        <span>{s.id}</span><span>{p.probes_executed ?? 0} probes · ${((s.budget.spent_usd ?? 0)).toFixed(4)}</span>
      </div>
    </Link>
  );
}
