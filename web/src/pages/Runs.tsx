import { Search, ShieldCheck, ShieldX } from "lucide-react";
import { useState } from "react";
import { api } from "../api";
import { ConfidenceMeter } from "../components/Charts";
import { HypothesisBoard } from "../components/Hypotheses";
import { InvestigationTabs, labelsFrom } from "../components/InvestigationTabs";
import { DispositionBadge, EscalateBadge, VerdictCard } from "../components/Verdict";
import { Checklist } from "../components/Checklist";
import { Stepper, stepsFromRun } from "../components/Stepper";
import { useLoad } from "../hooks";
import { Metrics, PageHead, Panel, Status, When } from "./common";

export function RunsPage() {
  const { data, error, loading, reload } = useLoad(api.runs, "runs");
  const [q, setQ] = useState("");
  const rows = (data ?? []).filter(
    (r) => !q || [r.run_id, r.agent_name, r.scenario_id, r.model_name, r.stop_reason].some((x) => x?.toLowerCase().includes(q.toLowerCase())),
  );
  return (
    <div className="sheet">
      <PageHead crumb="Workspace / Runs" title="Investigation runs" tags={<span className="faint small">{data?.length ?? 0} saved runs</span>}>
        <div className="search">
          <Search size={14} />
          <input placeholder="Filter runs…" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        <button onClick={reload}>Refresh</button>
      </PageHead>
      <Panel tight>
        <Status loading={loading} error={error} empty={data?.length === 0} emptyText="No runs yet." />
        {rows.length > 0 && (
          <table className="list">
            <thead>
              <tr>
                <th>Run</th>
                <th>Agent</th>
                <th>Model</th>
                <th>Stop</th>
                <th>Verdict</th>
                <th>Escalation</th>
                <th>Saved</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.run_id} className={r.escalate ? "hot" : undefined}>
                  <td className="idcell" style={{ maxWidth: 360, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                    <a href={`#/runs/${encodeURIComponent(r.run_id)}`}>{r.run_id}</a>
                    {!r.complete && <span className="warn small"> incomplete</span>}
                  </td>
                  <td>{r.agent_name}</td>
                  <td className="small mono faint" title={`configured: ${r.model_name ?? "-"}`}>
                    {r.models_used?.length ? r.models_used.join(", ") : r.model_name}
                  </td>
                  <td>{r.stop_reason ?? "-"}</td>
                  <td>
                    <DispositionBadge value={r.disposition} />
                  </td>
                  <td>
                    <EscalateBadge value={r.escalate} />
                  </td>
                  <td className="muted">
                    <When ts={r.saved_at_utc} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>
    </div>
  );
}

export function RunDetailPage({ runId }: { runId: string }) {
  const { data, error, loading } = useLoad(() => api.run(runId), `run:${runId}`);
  const [audit, setAudit] = useState<{ intact: boolean; detail: string } | null>(null);
  const [auditErr, setAuditErr] = useState<string | null>(null);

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
  const v = data?.verdict;
  const resolved = fs?.stop_reason === "resolved";
  return (
    <div className="with-aside">
      <div className="sheet">
        <PageHead
          crumb={
            <>
              <a href="#/runs">Runs</a> / <span className="mono">{runId}</span>
            </>
          }
          title={data?.meta?.scenario_id ? `Run · ${data.meta.scenario_id}` : "Investigation run"}
          sub={fs?.seed_alert}
          tags={
            data && (
              <>
                <DispositionBadge value={v?.disposition} />
                <EscalateBadge value={v?.escalate} />
                <span className={`badge ${resolved ? "green" : "orange"}`}>stop: {fs?.stop_reason ?? "-"}</span>
                {data.meta?.agent_name && <span className="badge violet">{data.meta.agent_name}</span>}
                {audit && (
                  <span className={`badge ${audit.intact ? "green" : "esc"}`} title={audit.detail}>
                    {audit.intact ? <ShieldCheck size={13} /> : <ShieldX size={13} />}
                    {audit.intact ? "Audit chain intact" : "Audit chain BROKEN"}
                  </span>
                )}
              </>
            )
          }
        >
          {auditErr && <span className="error small">{auditErr}</span>}
          <button onClick={verify}>Verify audit chain</button>
        </PageHead>
        <Status loading={loading} error={error} />
        {data && (
          <>
            <Metrics
              items={[
                { k: "Confidence", v: v ? <span className="row gap"><ConfidenceMeter value={v.confidence} /> {v.confidence}</span> : "-" },
                {
                  k: "Model",
                  v: v?.cost.models_used?.length ? v.cost.models_used.join(", ") : (data.meta?.model_name ?? "-"),
                  title: `configured: ${data.meta?.model_name ?? "?"} · prompt ${data.meta?.prompt_version ?? "?"}`,
                },
                { k: "Evidence", v: `${fs?.evidence?.length ?? 0} records` },
                { k: "Tool calls", v: fs?.usage.tool_calls ?? "-" },
                { k: "Tokens", v: fs ? fs.usage.total_tokens.toLocaleString() : "-" },
                { k: "Time", v: fs ? `${fs.usage.elapsed_seconds.toFixed(1)} s` : "-" },
              ]}
            />
            <InvestigationTabs
              evidence={fs?.evidence ?? []}
              labels={labelsFrom(fs?.entities)}
              verdict={v}
              report={data.report_markdown}
              extra={[
                {
                  key: "tools",
                  label: `Tool calls (${fs?.tool_history.length ?? 0})`,
                  content: (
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
                  ),
                },
                {
                  key: "llm",
                  label: `LLM calls (${data.llm_calls.length})`,
                  content: (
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
                            <td className="mono">{c.call_id}</td>
                            <td>
                              {c.model_name}
                              {c.fallback_used && (
                                <span className="warn" title={c.fallback_reasons?.join("\n") || undefined}>
                                  {" "}
                                  (fallback)
                                </span>
                              )}
                            </td>
                            <td>{c.usage?.total_tokens ?? "-"}</td>
                            <td>{c.latency_ms} ms</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  ),
                },
              ]}
            />
            <div style={{ marginTop: 18 }}>
              <Stepper steps={stepsFromRun(fs)} />
            </div>
          </>
        )}
      </div>
      {data && (
        <div className="aside">
          {v && <VerdictCard v={v} />}
          {v && <Checklist id={`run:${runId}`} items={v.next_steps} />}
          <Panel title="Hypotheses">
            <HypothesisBoard items={fs?.hypotheses ?? []} />
          </Panel>
        </div>
      )}
    </div>
  );
}
