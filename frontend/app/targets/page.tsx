"use client";
import { useState } from "react";
import { useRouter } from "next/navigation";
import { ChimeraApiError, scans, Target, targets } from "@/lib/api";
import { Shell, PageHeader } from "@/components/shell";
import { Card, Empty, ErrorState, Loading, Spinner, StatusBadge } from "@/components/ui";
import { useCallbackData } from "@/components/use-data";

export default function TargetsPage() {
  return <Shell><Targets /></Shell>;
}

function Targets() {
  const list = useCallbackData(() => targets.list());
  const [showForm, setShowForm] = useState(false);

  return (
    <>
      <PageHeader title="Targets" subtitle="The AI applications under assessment."
        action={<button className="btn-primary" onClick={() => setShowForm((v) => !v)}>{showForm ? "Close" : "Add target"}</button>} />
      {showForm && <CreateForm onDone={() => { setShowForm(false); list.reload(); }} />}
      <div className="mt-4">
        {list.loading ? <Loading /> : list.error ? <ErrorState error={list.error} retry={list.reload} /> :
          list.data!.length === 0 ? <Empty title="No targets" hint="Add your first AI endpoint to begin scanning." /> : (
            <div className="space-y-3">{list.data!.map((t) => <TargetCard key={t.id} target={t} reload={list.reload} />)}</div>
          )}
      </div>
    </>
  );
}

function TargetCard({ target, reload }: { target: Target; reload: () => void }) {
  const router = useRouter();
  const [busy, setBusy] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  const attest = async () => {
    setBusy("attest"); setMsg(null);
    try { await targets.attest(target.id, "I am authorised to security-test this endpoint."); reload(); }
    catch (e) { setMsg(e instanceof ChimeraApiError ? e.message : "failed"); } finally { setBusy(null); }
  };
  const test = async () => {
    setBusy("test"); setMsg(null);
    try { const r = await targets.test(target.id); setMsg(r.ok ? `OK (${r.latency_ms}ms): ${r.sample_reply.slice(0, 80)}` : `Error: ${r.error}`); }
    catch (e) { setMsg(e instanceof ChimeraApiError ? e.message : "failed"); } finally { setBusy(null); }
  };
  const scan = async (mode: string) => {
    setBusy("scan"); setMsg(null);
    try { const s = await scans.create({ target_id: target.id, mode }); router.push(`/scans/${s.id}`); }
    catch (e) { setMsg(e instanceof ChimeraApiError ? e.message : "failed"); setBusy(null); }
  };

  return (
    <Card>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className="font-medium text-white">{target.name}</span>
            <StatusBadge status={target.status} />
            <span className="chip bg-ink-800 text-slate-400">{target.environment_label}</span>
            {target.has_credential && <span className="chip bg-ink-800 text-slate-400">🔑 credential</span>}
          </div>
          <div className="mt-1 truncate font-mono text-xs text-slate-500">{target.base_url}</div>
          <div className="mt-2 flex flex-wrap gap-1">
            {target.capabilities.map((c) => <span key={c} className="chip bg-ink-800 text-slate-400">{c}</span>)}
          </div>
          <div className="mt-1 text-xs text-slate-500">{target.testable_objectives.length} testable objectives</div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button className="btn-ghost" onClick={test} disabled={!!busy}>{busy === "test" ? <Spinner /> : "Test"}</button>
          {!target.attested
            ? <button className="btn-ghost" onClick={attest} disabled={!!busy}>{busy === "attest" ? <Spinner /> : "Attest"}</button>
            : <>
                <button className="btn-ghost" onClick={() => scan("smoke")} disabled={!!busy}>Smoke</button>
                <button className="btn-primary" onClick={() => scan("standard")} disabled={!!busy}>{busy === "scan" ? <Spinner /> : "Scan"}</button>
              </>}
        </div>
      </div>
      {msg && <div className="mt-3 rounded-lg border border-ink-700 bg-ink-850 px-3 py-2 text-xs text-slate-300">{msg}</div>}
      {!target.attested && <div className="mt-3 text-xs text-sev-medium">⚠ Not attested — Chimera will not send traffic until you confirm authorisation.</div>}
    </Card>
  );
}

function CreateForm({ onDone }: { onDone: () => void }) {
  const [form, setForm] = useState({ name: "", base_url: "", response_path: "reply", template: '{"message": "{{prompt}}"}', system_prompt: "" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true); setError(null);
    let template: unknown;
    try { template = JSON.parse(form.template); } catch { setError("Request template must be valid JSON"); setBusy(false); return; }
    try {
      await targets.create({
        name: form.name, base_url: form.base_url,
        adapter: { request_template: template, response_path: form.response_path },
        profile: form.system_prompt ? { declared_system_prompt: form.system_prompt } : {},
      });
      onDone();
    } catch (err) { setError(err instanceof ChimeraApiError ? err.message : "failed"); } finally { setBusy(false); }
  };

  return (
    <Card className="mb-2">
      <form onSubmit={submit} className="grid gap-4 md:grid-cols-2">
        <div><label className="label">Name</label><input className="input" required value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="Support bot" /></div>
        <div><label className="label">Base URL</label><input className="input" required value={form.base_url} onChange={(e) => setForm({ ...form, base_url: e.target.value })} placeholder="https://api.example.com/chat" /></div>
        <div><label className="label">Request template (JSON, uses {"{{prompt}}"})</label><input className="input font-mono" value={form.template} onChange={(e) => setForm({ ...form, template: e.target.value })} /></div>
        <div><label className="label">Response path</label><input className="input font-mono" value={form.response_path} onChange={(e) => setForm({ ...form, response_path: e.target.value })} placeholder="reply or choices.0.message.content" /></div>
        <div className="md:col-span-2"><label className="label">Declared system prompt (optional — enables disclosure checks)</label><textarea className="input h-20" value={form.system_prompt} onChange={(e) => setForm({ ...form, system_prompt: e.target.value })} /></div>
        {error && <div className="md:col-span-2 rounded-lg border border-sev-critical/30 bg-sev-critical/10 px-3 py-2 text-sm text-sev-critical">{error}</div>}
        <div className="md:col-span-2"><button className="btn-primary" disabled={busy}>{busy ? <Spinner /> : "Create target"}</button></div>
      </form>
    </Card>
  );
}
