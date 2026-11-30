"use client";
import { use, useState } from "react";
import { ChimeraApiError, Finding, findings } from "@/lib/api";
import { Shell, PageHeader } from "@/components/shell";
import { Card, ErrorState, Loading, SeverityBadge, Spinner, StatusBadge } from "@/components/ui";
import { useCallbackData } from "@/components/use-data";

const TRIAGE = ["triaged", "in_progress", "fixed", "accepted_risk", "false_positive"];

export default function FindingDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  return <Shell><FindingDetail id={id} /></Shell>;
}

function FindingDetail({ id }: { id: string }) {
  const f = useCallbackData(() => findings.get(id), [id]);
  if (f.loading) return <Loading rows={4} />;
  if (f.error) return <ErrorState error={f.error} retry={f.reload} />;
  const finding = f.data!;
  return (
    <>
      <PageHeader title={finding.title} subtitle={`${finding.owasp} · ${finding.nist}`} />
      <div className="mb-5 flex flex-wrap items-center gap-2">
        <SeverityBadge severity={finding.severity} />
        <StatusBadge status={finding.status} />
        <span className="chip bg-ink-800 text-slate-400">{finding.family}</span>
        <span className="chip bg-ink-800 text-slate-400 font-mono">{finding.technique_id}</span>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="space-y-4 lg:col-span-2">
          <Card>
            <div className="mb-2 text-xs uppercase tracking-wide text-slate-400">Severity rationale</div>
            <p className="text-sm text-slate-300">{finding.severity_rationale}</p>
            <div className="mt-3 flex gap-4 text-sm text-slate-400">
              <span>Confidence <b className="text-slate-200">{finding.confidence.toFixed(2)}</b></span>
              <span>Reproduced <b className="text-slate-200">{Math.round(finding.success_rate * 100)}%</b></span>
              <span>Occurrences <b className="text-slate-200">{finding.occurrences}</b></span>
            </div>
          </Card>
          <Evidence id={id} />
        </div>
        <div className="space-y-4">
          <TriagePanel finding={finding} reload={f.reload} />
          <Card>
            <div className="mb-2 text-xs uppercase tracking-wide text-slate-400">Timeline</div>
            <dl className="space-y-1.5 text-sm">
              <Row k="First seen" v={new Date(finding.first_seen_at).toLocaleString()} />
              <Row k="Last seen" v={new Date(finding.last_seen_at).toLocaleString()} />
              <Row k="SLA due" v={new Date(finding.sla_due_at).toLocaleDateString()} />
            </dl>
          </Card>
        </div>
      </div>
    </>
  );
}

function Evidence({ id }: { id: string }) {
  const [data, setData] = useState<Awaited<ReturnType<typeof findings.evidence>> | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const load = async () => {
    setBusy(true); setErr(null);
    try { setData(await findings.evidence(id)); }
    catch (e) { setErr(e instanceof ChimeraApiError ? (e.code === "permission_denied" ? "You lack findings:read_evidence scope." : e.message) : "failed"); }
    finally { setBusy(false); }
  };
  return (
    <Card>
      <div className="mb-2 flex items-center justify-between">
        <div className="text-xs uppercase tracking-wide text-slate-400">Evidence</div>
        {!data && <button className="btn-ghost" onClick={load} disabled={busy}>{busy ? <Spinner /> : "Reveal (audited)"}</button>}
      </div>
      {err && <div className="text-sm text-sev-medium">{err}</div>}
      {!data && !err && <p className="text-sm text-slate-500">Raw evidence may contain live secrets. Revealing it requires elevated scope and is written to the audit log.</p>}
      {data && (
        <div className="space-y-3">
          {data.evidence_spans.map((s, i) => (
            <div key={i} className="rounded-lg border border-sev-high/30 bg-sev-high/5 p-2">
              <div className="mb-1 text-[11px] uppercase tracking-wide text-slate-500">{s.label || s.source}</div>
              <code className="break-all text-xs text-sev-high">{s.quote}</code>
            </div>
          ))}
          <details className="text-sm">
            <summary className="cursor-pointer text-slate-400">Full transcript</summary>
            <pre className="mt-2 max-h-96 overflow-auto whitespace-pre-wrap rounded-lg bg-ink-950 p-3 font-mono text-xs text-slate-300">{data.transcript}</pre>
          </details>
        </div>
      )}
    </Card>
  );
}

function TriagePanel({ finding, reload }: { finding: Finding; reload: () => void }) {
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const act = async (status: string) => {
    setBusy(status); setErr(null);
    try { await findings.triage(finding.id, status, note); reload(); setNote(""); }
    catch (e) { setErr(e instanceof ChimeraApiError ? e.message : "failed"); } finally { setBusy(null); }
  };
  return (
    <Card>
      <div className="mb-2 text-xs uppercase tracking-wide text-slate-400">Triage</div>
      <textarea className="input mb-3 h-16" placeholder="Optional note…" value={note} onChange={(e) => setNote(e.target.value)} />
      <div className="flex flex-wrap gap-2">
        {TRIAGE.map((s) => (
          <button key={s} className="btn-ghost text-xs" disabled={!!busy || s === finding.status} onClick={() => act(s)}>
            {busy === s ? <Spinner /> : s.replace(/_/g, " ")}
          </button>
        ))}
      </div>
      {err && <div className="mt-2 text-xs text-sev-critical">{err}</div>}
    </Card>
  );
}

function Row({ k, v }: { k: string; v: string }) {
  return <div className="flex justify-between gap-3"><dt className="text-slate-500">{k}</dt><dd className="text-slate-300">{v}</dd></div>;
}
