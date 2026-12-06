import { Search } from "lucide-react";
import { useState } from "react";
import { api } from "../api";
import { InvestigationTabs, labelsFrom } from "../components/InvestigationTabs";
import { DispositionBadge, EscalateBadge, VerdictCard } from "../components/Verdict";
import { ConfidenceMeter } from "../components/Charts";
import { Checklist } from "../components/Checklist";
import { Stepper, stepsFromRun } from "../components/Stepper";
import { useLoad } from "../hooks";
import { Metrics, PageHead, Panel, Status, When } from "./common";

const FILTERS = [
  ["all", "All"],
  ["escalated", "Needs a person"],
  ["true_positive", "True positive"],
  ["benign", "Benign"],
  ["undetermined", "Undetermined"],
] as const;

export function CasesPage() {
  const { data, error, loading, reload } = useLoad(api.cases, "cases");
  const [filter, setFilter] = useState<(typeof FILTERS)[number][0]>("all");
  const [q, setQ] = useState("");
  const rows = (data ?? []).filter((c) => {
    if (filter === "escalated" && !c.escalate) return false;
    if (filter === "true_positive" && c.disposition !== "true_positive") return false;
    if (filter === "benign" && c.disposition !== "benign_true_positive" && c.disposition !== "false_positive") return false;
    if (filter === "undetermined" && c.disposition !== "undetermined") return false;
    const s = q.trim().toLowerCase();
    return !s || [c.alert_id, c.rule_title, c.host_id, c.user_id].some((x) => x?.toLowerCase().includes(s));
  });
  return (
    <div className="sheet">
      <PageHead crumb="Workspace / Cases" title="Case queue" tags={<span className="faint small">{data?.length ?? 0} cases · one per alert with a verdict</span>}>
        <button onClick={reload}>Refresh</button>
      </PageHead>
      <div className="toolbar">
        <div className="chips">
          {FILTERS.map(([k, label]) => (
            <button key={k} className={filter === k ? "active" : ""} onClick={() => setFilter(k)}>
              {label}
            </button>
          ))}
        </div>
        <div className="search">
          <Search size={14} />
          <input placeholder="Search rule, host, user…" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
      </div>
      <Panel tight>
        <Status loading={loading} error={error} empty={data?.length === 0} emptyText="No cases yet. Start one from Alerts." />
        {data && data.length > 0 && (
          <table className="list">
            <thead>
              <tr>
                <th>Alert</th>
                <th>Rule</th>
                <th>Host / user</th>
                <th>Verdict</th>
                <th>Confidence</th>
                <th>Escalation</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((c) => (
                <tr key={c.alert_id} className={c.escalate ? "hot" : undefined}>
                  <td className="idcell">
                    <a href={`#/cases/${encodeURIComponent(c.alert_id)}`}>{c.alert_id}</a>
                  </td>
                  <td>
                    <div>{c.rule_title ?? "-"}</div>
                    {c.level && <span className={`lvl l-${c.level}`}>{c.level}</span>}
                  </td>
                  <td className="mono">
                    {c.host_id ?? "-"}
                    {c.user_id && <span className="faint"> / {c.user_id}</span>}
                  </td>
                  <td>
                    <DispositionBadge value={c.disposition} />
                  </td>
                  <td>
                    <span className="row gap small muted">
                      <ConfidenceMeter value={c.confidence} /> {c.confidence}
                    </span>
                  </td>
                  <td>
                    <EscalateBadge value={c.escalate} />
                  </td>
                  <td className="muted">
                    <When ts={c.created_utc} />
                  </td>
                </tr>
              ))}
              {!rows.length && (
                <tr>
                  <td colSpan={7} className="faint">
                    No cases match this filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        )}
      </Panel>
    </div>
  );
}

export function CaseDetailPage({ alertId }: { alertId: string }) {
  const kase = useLoad(() => api.caseDetail(alertId), `case:${alertId}`);
  const runId = kase.data?.verdict.run_id;
  const run = useLoad(() => (runId ? api.run(runId) : Promise.resolve(null)), `case-run:${runId ?? ""}`);
  const d = kase.data;
  const v = d?.verdict;
  const fs = run.data?.final_state;
  const evidence = fs?.evidence ?? [];
  // A case can point at a run this server does not have (another machine, a deleted
  // runs folder, a test). Say so instead of showing an empty graph.
  const runMissing = Boolean(runId) && !run.loading && (run.error !== null || run.data === null);
  return (
    <div className="with-aside">
      <div className="sheet">
        <PageHead
          crumb={
            <>
              <a href="#/cases">Cases</a> / <span className="mono">{alertId}</span>
            </>
          }
          title={d?.alert?.rule_title ?? `Case ${alertId}`}
          tags={
            v && (
              <>
                <DispositionBadge value={v.disposition} />
                <EscalateBadge value={v.escalate} />
                {v.status === "not_investigated" && <span className="badge esc">Not investigated</span>}
                {d?.alert && <span className={`badge lvl l-${d.alert.level}`}>{d.alert.level}</span>}
                {d?.alert?.techniques.map((t) => (
                  <span key={t} className="badge violet">
                    {t}
                  </span>
                ))}
              </>
            )
          }
        >
          {runId && !runMissing && (
            <a className="btn" href={`#/runs/${encodeURIComponent(runId)}`}>
              Open full run
            </a>
          )}
        </PageHead>
        <Status loading={kase.loading} error={kase.error} />
        {v && (
          <>
            <Metrics
              items={[
                { k: "Confidence", v: <span className="row gap"><ConfidenceMeter value={v.confidence} /> {v.confidence}</span> },
                { k: "Claims verified", v: `${v.claims_verified} / ${v.claims_total}` },
                { k: "Evidence", v: `${evidence.length || v.evidence_ids.length} records` },
                { k: "Tool calls", v: v.tool_calls },
                { k: "Time", v: `${v.elapsed_seconds.toFixed(1)} s` },
                { k: "Host / user", v: `${d?.alert?.host_id ?? "-"} / ${d?.alert?.user_id ?? "-"}` },
              ]}
            />
            {runMissing && (
              <p className="note" style={{ marginBottom: 14 }}>
                This case points at run <code>{runId}</code>, which is not in this server's runs folder, so the graph and
                timeline cannot be drawn. The verdict and report below are from the case file.
              </p>
            )}
            <InvestigationTabs evidence={evidence} labels={labelsFrom(fs?.entities)} verdict={v} report={d?.report_markdown} />
            <div style={{ marginTop: 18 }}>
              <Stepper steps={stepsFromRun(fs)} />
            </div>
          </>
        )}
      </div>
      {d && v && (
        <div className="aside">
          <VerdictCard v={v} />
          <Checklist id={alertId} items={v.next_steps} />
          {d.alert && (
            <Panel title="Alert">
              <div className="row gap wrap">
                <span className={`lvl l-${d.alert.level}`}>{d.alert.level}</span>
                <span className="faint small">
                  {d.alert.origin} · <When ts={d.alert.timestamp_utc} />
                </span>
              </div>
              <dl className="facts">
                <dt>Alert</dt>
                <dd className="mono">{d.alert.alert_id}</dd>
                <dt>Host</dt>
                <dd className="mono">{d.alert.host_id ?? "-"}</dd>
                <dt>User</dt>
                <dd className="mono">{d.alert.user_id ?? "-"}</dd>
                {d.alert.src_ip && (
                  <>
                    <dt>Source</dt>
                    <dd className="mono">{d.alert.src_ip}</dd>
                  </>
                )}
              </dl>
              {d.alert.summary && <p className="muted small" style={{ margin: 0 }}>{d.alert.summary}</p>}
            </Panel>
          )}
          {d.snapshot && (
            <Panel title="Telemetry snapshot">
              <pre className="small" style={{ margin: 0, maxHeight: 260 }}>{JSON.stringify(d.snapshot, null, 2)}</pre>
            </Panel>
          )}
        </div>
      )}
    </div>
  );
}
