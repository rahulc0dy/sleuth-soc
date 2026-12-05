import type {
  AgentEvent, Alert, CaseDetail, CaseSummary, Health, JobInfo, RecordLookup, RunDetail, RunSummary, Scenario,
} from "./types";

const TOKEN_KEY = "sleuthsoc.apiToken";

export function getToken(): string {
  return localStorage.getItem(TOKEN_KEY) ?? "";
}

export function setToken(token: string): void {
  if (token) localStorage.setItem(TOKEN_KEY, token);
  else localStorage.removeItem(TOKEN_KEY);
}

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

async function call<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  const token = getToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (init.body) headers.set("Content-Type", "application/json");
  const resp = await fetch(path, { ...init, headers });
  const body = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new ApiError(resp.status, body.error ?? resp.statusText);
  return body as T;
}

const enc = encodeURIComponent;

export const api = {
  health: () => call<Health>("/api/health"),
  cases: () => call<CaseSummary[]>("/api/cases"),
  caseDetail: (id: string) => call<CaseDetail>(`/api/cases/${enc(id)}`),
  alerts: () => call<Alert[]>("/api/alerts"),
  scenarios: () => call<Scenario[]>("/api/scenarios"),
  runs: () => call<RunSummary[]>("/api/runs"),
  run: (id: string) => call<RunDetail>(`/api/runs/${enc(id)}`),
  verifyAudit: (id: string) =>
    call<{ intact: boolean; detail: string; expected_head: string | null }>(`/api/runs/${enc(id)}/audit`),
  record: (id: string) => call<RecordLookup>(`/api/records/${enc(id)}`),
  job: (id: string) => call<JobInfo>(`/api/jobs/${enc(id)}`),
  // Long-poll rather than EventSource, so the bearer token can be sent as a header.
  jobEvents: (id: string, after: number, wait = 20) =>
    call<{ job: JobInfo; events: AgentEvent[] }>(`/api/jobs/${enc(id)}/events?after=${after}&wait=${wait}`),
  start: (body: { agent: string; alert_id?: string; scenario_id?: string; seed_alert?: string; use_context?: boolean }) =>
    call<JobInfo>("/api/investigations", { method: "POST", body: JSON.stringify(body) }),
};
