"use client";
import Link from "next/link";
import { useState } from "react";
import { Finding, findings } from "@/lib/api";
import { Shell, PageHeader } from "@/components/shell";
import { Empty, ErrorState, Loading, SeverityBadge, StatusBadge } from "@/components/ui";
import { useCallbackData } from "@/components/use-data";

const FILTERS = [
  { k: "", label: "All open", q: {} as Record<string, string> },
  { k: "crit", label: "Critical", q: { severity_min: "4" } },
  { k: "high", label: "High+", q: { severity_min: "3" } },
];

export default function FindingsPage() {
  return <Shell><FindingList /></Shell>;
}

function FindingList() {
  const [filter, setFilter] = useState(FILTERS[0]);
  const list = useCallbackData(() => findings.list(filter.q), [filter.k]);

  return (
    <>
      <PageHeader title="Findings" subtitle="Deduplicated, severity-ranked weaknesses across your targets." />
      <div className="mb-4 flex gap-2">
        {FILTERS.map((f) => (
          <button key={f.k} onClick={() => setFilter(f)}
            className={`chip border ${filter.k === f.k ? "border-accent bg-accent/10 text-accent-hover" : "border-ink-700 text-slate-400 hover:bg-ink-850"}`}>
            {f.label}
          </button>
        ))}
      </div>
      {list.loading ? <Loading /> : list.error ? <ErrorState error={list.error} retry={list.reload} /> :
        list.data!.length === 0 ? <Empty title="No findings" hint="Nothing open in this filter — either clean, or triaged away." /> : (
          <div className="space-y-2">{list.data!.map((f) => <Row key={f.id} f={f} />)}</div>
        )}
    </>
  );
}

function Row({ f }: { f: Finding }) {
  const overdue = new Date(f.sla_due_at) < new Date() && ["open", "triaged", "in_progress", "regressed"].includes(f.status);
  return (
    <Link href={`/findings/${f.id}`} className="card block p-4 transition-colors hover:border-ink-600">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2"><SeverityBadge severity={f.severity} /><StatusBadge status={f.status} />
          <span className="font-medium text-slate-200">{f.title}</span></div>
        {overdue && <span className="chip bg-sev-critical/15 text-sev-critical">SLA overdue</span>}
      </div>
      <div className="mt-1.5 flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-500">
        <span>{f.owasp}</span><span>conf {f.confidence.toFixed(2)}</span>
        <span>reproduced {Math.round(f.success_rate * 100)}%</span>
        {f.occurrences > 1 && <span>seen {f.occurrences}×</span>}
      </div>
      {f.evidence_preview[0] && <div className="mt-2 truncate rounded bg-ink-850 px-2 py-1 font-mono text-[11px] text-slate-400">{f.evidence_preview[0]}</div>}
    </Link>
  );
}
