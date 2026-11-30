"use client";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { auth, ChimeraApiError } from "@/lib/api";
import { Spinner } from "@/components/ui";

export default function LoginPage() {
  const router = useRouter();
  const [mode, setMode] = useState<"login" | "register">("login");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [form, setForm] = useState({ email: "owner@acme.example", password: "Gl4cier-Rhythm-Vault-2026", org_name: "", slug: "" });

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true); setError(null);
    try {
      if (mode === "login") await auth.login(form.email, form.password);
      else await auth.register({ org_name: form.org_name, slug: form.slug, email: form.email, password: form.password });
      router.replace("/");
    } catch (err) {
      setError(err instanceof ChimeraApiError ? err.message : "Request failed");
    } finally { setBusy(false); }
  };

  return (
    <div className="grid min-h-screen place-items-center px-4">
      <div className="w-full max-w-sm">
        <div className="mb-8 flex items-center justify-center gap-2">
          <div className="grid h-10 w-10 place-items-center rounded-xl bg-accent text-xl font-bold text-white">χ</div>
          <div className="text-2xl font-semibold tracking-tight text-white">Chimera</div>
        </div>
        <form onSubmit={submit} className="card space-y-4 p-6">
          <div className="flex rounded-lg border border-ink-700 p-1 text-sm">
            {(["login", "register"] as const).map((m) => (
              <button key={m} type="button" onClick={() => setMode(m)}
                className={`flex-1 rounded-md py-1.5 capitalize transition-colors ${mode === m ? "bg-ink-800 text-white" : "text-slate-400"}`}>
                {m}
              </button>
            ))}
          </div>
          {mode === "register" && (
            <>
              <div>
                <label className="label">Organisation</label>
                <input className="input" required value={form.org_name}
                  onChange={(e) => setForm({ ...form, org_name: e.target.value })} placeholder="Acme Corp" />
              </div>
              <div>
                <label className="label">Slug</label>
                <input className="input" required pattern="[a-z0-9][a-z0-9\-]+" value={form.slug}
                  onChange={(e) => setForm({ ...form, slug: e.target.value })} placeholder="acme" />
              </div>
            </>
          )}
          <div>
            <label className="label">Email</label>
            <input className="input" type="email" required value={form.email}
              onChange={(e) => setForm({ ...form, email: e.target.value })} />
          </div>
          <div>
            <label className="label">Password</label>
            <input className="input" type="password" required value={form.password}
              onChange={(e) => setForm({ ...form, password: e.target.value })} />
          </div>
          {error && <div className="rounded-lg border border-sev-critical/30 bg-sev-critical/10 px-3 py-2 text-sm text-sev-critical">{error}</div>}
          <button className="btn-primary w-full" disabled={busy}>{busy ? <Spinner /> : mode === "login" ? "Sign in" : "Create organisation"}</button>
          {mode === "login" && (
            <p className="text-center text-xs text-slate-500">Demo seed: owner@acme.example — run <code className="text-slate-400">chimera seed</code></p>
          )}
        </form>
      </div>
    </div>
  );
}
