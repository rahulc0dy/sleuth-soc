import { useState } from "react";
import { api } from "../api";
import { HypothesisBoard } from "../components/Hypotheses";
import { Markdown } from "../components/Markdown";
import { DispositionBadge, EscalateBadge, VerdictCard } from "../components/Verdict";
import { useLoad } from "../hooks";
import { Status, When } from "./common";

export function RunsPage() {
  const { data, error, loading, reload } = useLoad(api.runs, "runs");
  const [q, setQ] = useState("");
  const rows = (data ?? []).filter(
    (r) => !q || [r.run_id, r.agent_name, r.scenario_id, r.model_name, r.stop_reason].some((x) => x?.toLowerCase().includes(q.toLowerCase())),
  );
  return (
    <>
      <div className="row between">
        <h2>Runs</h2>
        <div className="row gap">
          <input placeholder="Filter…" value={q} onChange={(e) => setQ(e.target.value)} />
          <button onClick={reload}>Refresh</button>
        </div>
      </div>
      <Status loading={loading} error={error} empty={data?.length === 0} emptyText="No runs yet." />
      {rows.length > 0 && (
        <table className="list">
          <thead>
            <tr>
              <th>Run</th>
              <th>Agent</th>
              <th>Task</th>
              <th>Model</th>
              <th>Stop</th>
              <th>Verdict</th>
              <th></th>
              <th>Saved</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.run_id}>
                <td>
                  <a href={`#/runs/${encodeURIComponent(r.run_id)}`}>{r.run_id}</a>
                  {!r.complete && <span className="warn small"> incomplete</span>}
                </td>
                <td>{r.agent_name}</td>
                <td>{r.scenario_id ?? "-"}</td>
                <td className="small">{r.model_name}</td>
                <td>{r.stop_reason ?? "-"}</td>
                <td>
                  <DispositionBadge value={r.disposition} />
                </td>
                <td>
                  <EscalateBadge value={r.escalate} />
                </td>
                <td>
                  <When ts={r.saved_at_utc} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}

export function RunDetailPage({ runId }: { runId: string }) {
  const { data, error, loading } = useLoad(() => api.run(runId), `run:${runId}`);
  const [audit, setAudit] = useState<{ intact: boolean; detail: string } | null>(null);
  const [auditErr, setAuditErr] = useState<string | null>(null);
  const [tab, setTab] = useState<"report" | "tools" | "llm">("report");

  async function verify() {
    setAudit(null);
    setAuditErr(null);
    try {
      setAudit(await api.verifyAudit(runId));
    } catch (e) {
      setAuditErr(e instanceof Error ? e.message : String(e));
    }
  }

  const fs = data?.final_state;
  return (
    <>
      <p>
        <a href="#/runs">← Runs</a>
      </p>
      <h2>Run {runId}</h2>
      <Status loading={loading} error={error} />
      {data && (
        <>
          <p className="muted">
            {data.meta?.agent_name} · {data.meta?.model_name} · prompt {data.meta?.prompt_version ?? "?"}
            {fs && (
              <>
                {" "}· {fs.usage.tool_calls} tool calls · {fs.usage.total_tokens.toLocaleString()} tokens · stop{" "}
                <b>{fs.stop_reason}</b>
              </>
            )}
          </p>
          <div className="row gap">
            <button onClick={verify}>Verify audit chain</button>
            {audit && (
              <span className={audit.intact ? "ok" : "error"}>
                {audit.intact ? "Intact" : "BROKEN"}: {audit.detail}
              </span>
            )}
            {auditErr && <span className="error">{auditErr}</span>}
          </div>
          <div className="grid2">
            <div>
              {data.verdict && <VerdictCard v={data.verdict} />}
              <section className="card">
                <h3>Hypotheses</h3>
                <HypothesisBoard items={fs?.hypotheses ?? []} />
              </section>
            </div>
            <section className="card">
              <div className="tabs">
                {(["report", "tools", "llm"] as const).map((t) => (
                  <button key={t} className={tab === t ? "active" : ""} onClick={() => setTab(t)}>
                    {t === "report" ? "Report" : t === "tools" ? `Tool calls (${fs?.tool_history.length ?? 0})` : `LLM calls (${data.llm_calls.length})`}
                  </button>
                ))}
              </div>
              {tab === "report" &&
                (data.report_markdown ? <Markdown text={data.report_markdown} /> : <p className="muted">No report saved.</p>)}
              {tab === "tools" && (
                <table className="list small">
                  <thead>
                    <tr>
                      <th>Step</th>
                      <th>Tool</th>
                      <th>Arguments</th>
                      <th>Rows</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(fs?.tool_history ?? []).map((t) => (
                      <tr key={t.query_id}>
                        <td>{t.step}</td>
                        <td>
                          <code>{t.tool_name}</code>
                        </td>
                        <td className="args">{JSON.stringify(t.arguments)}</td>
                        <td>{t.ok ? t.row_count : <span className="error">{t.error ?? "failed"}</span>}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
              {tab === "llm" && (
                <table className="list small">
                  <thead>
                    <tr>
                      <th>Call</th>
                      <th>Model</th>
                      <th>Tokens</th>
                      <th>Latency</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.llm_calls.map((c) => (
                      <tr key={c.call_id}>
                        <td>{c.call_id}</td>
                        <td>
                          {c.model_name}
                          {c.fallback_used && <span className="warn"> (fallback)</span>}
                        </td>
                        <td>{c.usage?.total_tokens ?? "-"}</td>
                        <td>{c.latency_ms} ms</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </section>
          </div>
        </>
      )}
    </>
  );
}
