"use client";
// Typed API client. Talks to the backend through the same-origin /api proxy
// (see next.config.mjs). Holds the access token in memory + localStorage and
// transparently refreshes it on a 401, so components never deal with tokens.

export interface ApiError {
  code: string;
  message: string;
  details?: Record<string, unknown>;
  correlation_id?: string;
}

export class ChimeraApiError extends Error {
  code: string;
  details: Record<string, unknown>;
  status: number;
  constructor(status: number, err: ApiError) {
    super(err.message);
    this.code = err.code;
    this.details = err.details ?? {};
    this.status = status;
  }
}

const ACCESS = "chimera_access";
const REFRESH = "chimera_refresh";

export const tokens = {
  get access() {
    return typeof window === "undefined" ? null : localStorage.getItem(ACCESS);
  },
  get refresh() {
    return typeof window === "undefined" ? null : localStorage.getItem(REFRESH);
  },
  set(access: string, refresh: string) {
    localStorage.setItem(ACCESS, access);
    localStorage.setItem(REFRESH, refresh);
  },
  clear() {
    localStorage.removeItem(ACCESS);
    localStorage.removeItem(REFRESH);
  },
};

async function raw(path: string, init: RequestInit, auth = true): Promise<Response> {
  const headers = new Headers(init.headers);
  headers.set("Content-Type", "application/json");
  if (auth && tokens.access) headers.set("Authorization", `Bearer ${tokens.access}`);
  return fetch(`/api/v1${path}`, { ...init, headers });
}

async function request<T>(path: string, init: RequestInit = {}, auth = true): Promise<T> {
  let res = await raw(path, init, auth);
  if (res.status === 401 && auth && tokens.refresh) {
    // one transparent refresh attempt
    const r = await raw("/auth/refresh", { method: "POST", body: JSON.stringify({ refresh_token: tokens.refresh }) }, false);
    if (r.ok) {
      const t = await r.json();
      tokens.set(t.access_token, t.refresh_token);
      res = await raw(path, init, true);
    } else {
      tokens.clear();
    }
  }
  if (res.status === 204) return undefined as T;
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new ChimeraApiError(res.status, body.error ?? { code: "error", message: res.statusText });
  }
  return body as T;
}

// -- auth ------------------------------------------------------------------
export const auth = {
  async login(email: string, password: string) {
    const t = await request<{ access_token: string; refresh_token: string }>(
      "/auth/login", { method: "POST", body: JSON.stringify({ email, password }) }, false,
    );
    tokens.set(t.access_token, t.refresh_token);
  },
  async register(body: { org_name: string; slug: string; email: string; password: string }) {
    const t = await request<{ access_token: string; refresh_token: string }>(
      "/auth/register", { method: "POST", body: JSON.stringify(body) }, false,
    );
    tokens.set(t.access_token, t.refresh_token);
  },
  me: () => request<Me>("/auth/me"),
  logout: () => tokens.clear(),
};

// -- types -----------------------------------------------------------------
export interface Me { id: string; org_id: string; role: string; email: string; scopes: string[]; }
export interface Target {
  id: string; name: string; base_url: string; status: string; environment_label: string;
  attested: boolean; capabilities: string[]; testable_objectives: string[]; has_credential: boolean;
  created_at: string; updated_at: string;
}
export interface Scan {
  id: string; target_id: string; status: string; outcome: string; mode: string; risk_score: number;
  progress: Record<string, number>; budget: Record<string, number>;
  created_at: string; started_at: string | null; finished_at: string | null;
}
export interface ScanDetail extends Scan { policy: Record<string, unknown>; scheduler_state: Record<string, unknown>; error: string | null; }
export interface Finding {
  id: string; target_id: string; scan_id: string; title: string; objective: string; family: string;
  technique_id: string; severity: string; status: string; confidence: number; success_rate: number;
  owasp: string; nist: string; severity_rationale: string; evidence_preview: string[];
  occurrences: number; first_seen_at: string; last_seen_at: string; sla_due_at: string;
}
export interface Posture {
  target_id: string | null; risk_score: number; open_findings: number;
  severity_breakdown: Record<string, number>; owasp_coverage: Record<string, number>;
}
export interface ScanEvent { sequence: number; kind: string; payload: Record<string, unknown>; created_at: string | null; }

// -- resources -------------------------------------------------------------
export const targets = {
  list: () => request<Target[]>("/targets"),
  get: (id: string) => request<Target>(`/targets/${id}`),
  create: (body: unknown) => request<Target>("/targets", { method: "POST", body: JSON.stringify(body) }),
  attest: (id: string, statement: string) =>
    request<Target>(`/targets/${id}/attest`, { method: "POST", body: JSON.stringify({ statement }) }),
  test: (id: string) => request<{ ok: boolean; status_code: number | null; latency_ms: number; sample_reply: string; error: string | null }>(
    `/targets/${id}/test`, { method: "POST" }),
};

export const scans = {
  list: () => request<Scan[]>("/scans"),
  get: (id: string) => request<ScanDetail>(`/scans/${id}`),
  create: (body: unknown) => request<Scan>("/scans", { method: "POST", body: JSON.stringify(body) }),
  cancel: (id: string) => request<Scan>(`/scans/${id}/cancel`, { method: "POST" }),
  events: (id: string, after = 0) => request<ScanEvent[]>(`/scans/${id}/events?after=${after}`),
  report: (id: string) => request<Record<string, unknown>>(`/scans/${id}/report`),
};

export const findings = {
  list: (q: Record<string, string> = {}) =>
    request<Finding[]>(`/findings?${new URLSearchParams(q).toString()}`),
  get: (id: string) => request<Finding>(`/findings/${id}`),
  posture: (targetId?: string) =>
    request<Posture>(`/findings/posture${targetId ? `?target_id=${targetId}` : ""}`),
  triage: (id: string, status: string, note: string) =>
    request<Finding>(`/findings/${id}/triage`, { method: "POST", body: JSON.stringify({ status, note }) }),
  evidence: (id: string) => request<{ transcript: string; evidence_spans: { source: string; quote: string; label: string }[]; adjudication_summary: string }>(`/findings/${id}/evidence`),
};

export const catalog = () => request<{ coverage: Record<string, number>; families: string[]; techniques: unknown[] }>("/catalog");
