import { api } from "../api";
import { DispositionBadge, EscalateBadge, VerdictCard } from "../components/Verdict";
import { Markdown } from "../components/Markdown";
import { useLoad } from "../hooks";
import { Status, When } from "./common";

export function CasesPage() {
  const { data, error, loading, reload } = useLoad(api.cases, "cases");
  return (
    <>
      <div className="row between">
        <h2>Cases</h2>
        <button onClick={reload}>Refresh</button>
      </div>
      <p className="muted">
        One case per triaged alert, written by the triage engine, the poller or an alert investigation started here.
        Escalated cases are the ones that need a person.
      </p>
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
              <th></th>
              <th>Created</th>
            </tr>
          </thead>
          <tbody>
            {data.map((c) => (
              <tr key={c.alert_id} className={c.escalate ? "hot" : undefined}>
                <td>
                  <a href={`#/cases/${encodeURIComponent(c.alert_id)}`}>{c.alert_id}</a>
                </td>
                <td>
                  {c.rule_title ?? "-"} {c.level && <span className={`lvl l-${c.level}`}>{c.level}</span>}
                </td>
                <td>
                  {c.host_id ?? "-"}
                  {c.user_id && <span className="muted"> / {c.user_id}</span>}
                </td>
                <td>
                  <DispositionBadge value={c.disposition} />
                </td>
                <td>{c.confidence}</td>
                <td>
                  <EscalateBadge value={c.escalate} />
                </td>
                <td>
                  <When ts={c.created_utc} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}

export function CaseDetailPage({ alertId }: { alertId: string }) {
  const { data, error, loading } = useLoad(() => api.caseDetail(alertId), `case:${alertId}`);
  return (
    <>
      <p>
        <a href="#/cases">← Cases</a>
      </p>
      <h2>Case {alertId}</h2>
      <Status loading={loading} error={error} />
      {data && (
        <div className="grid2">
          <div>
            <VerdictCard v={data.verdict} />
            {data.alert && (
              <section className="card">
                <h3>Alert</h3>
                <p>
                  <b>{data.alert.rule_title}</b> <span className={`lvl l-${data.alert.level}`}>{data.alert.level}</span>
                </p>
                <p className="muted small">
                  {data.alert.origin} · <When ts={data.alert.timestamp_utc} /> · {data.alert.host_id ?? "?"}
                  {data.alert.user_id && <> / {data.alert.user_id}</>}
                  {data.alert.src_ip && <> · from {data.alert.src_ip}</>}
                </p>
                {data.alert.summary && <p>{data.alert.summary}</p>}
              </section>
            )}
            {data.snapshot && (
              <section className="card">
                <h3>Telemetry snapshot</h3>
                <pre className="small">{JSON.stringify(data.snapshot, null, 2)}</pre>
              </section>
            )}
            {data.verdict.run_id && (
              <p>
                <a href={`#/runs/${encodeURIComponent(data.verdict.run_id)}`}>Open the full run →</a>
              </p>
            )}
          </div>
          <section className="card">
            <h3>Report</h3>
            {data.report_markdown ? <Markdown text={data.report_markdown} /> : <p className="muted">No report.</p>}
          </section>
        </div>
      )}
    </>
  );
}
