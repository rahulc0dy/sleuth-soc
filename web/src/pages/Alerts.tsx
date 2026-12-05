import { useState } from "react";
import { api } from "../api";
import { go, useLoad } from "../hooks";
import { Status, When } from "./common";

export const AGENTS = ["evidence_grounded", "react", "plan_execute"] as const;
const LEVEL_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, informational: 4 };

export function AlertsPage() {
  const alerts = useLoad(api.alerts, "alerts");
  const scenarios = useLoad(api.scenarios, "scenarios");
  const [agent, setAgent] = useState<string>(AGENTS[0]);
  const [useContext, setUseContext] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState("");

  async function start(body: { alert_id?: string; scenario_id?: string }) {
    setBusy(body.alert_id ?? body.scenario_id ?? "");
    setError(null);
    try {
      const job = await api.start({ agent, use_context: useContext, ...body });
      go(`/jobs/${job.job_id}`);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  const q = filter.trim().toLowerCase();
  const rows = (alerts.data ?? [])
    .filter((a) => !q || [a.alert_id, a.rule_title, a.host_id, a.user_id].some((x) => x?.toLowerCase().includes(q)))
    .sort((a, b) => (LEVEL_ORDER[a.level] ?? 9) - (LEVEL_ORDER[b.level] ?? 9) || b.timestamp_utc.localeCompare(a.timestamp_utc));

  return (
    <>
      <h2>Alerts</h2>
      <div className="card row gap wrap">
        <label>
          Agent{" "}
          <select value={agent} onChange={(e) => setAgent(e.target.value)}>
            {AGENTS.map((a) => (
              <option key={a}>{a}</option>
            ))}
          </select>
        </label>
        <label>
          <input type="checkbox" checked={useContext} onChange={(e) => setUseContext(e.target.checked)} /> Use organisation context
        </label>
        <input placeholder="Filter by rule, host, user…" value={filter} onChange={(e) => setFilter(e.target.value)} />
      </div>
      {error && <p className="error">{error}</p>}
      <Status loading={alerts.loading} error={alerts.error} empty={alerts.data?.length === 0} emptyText="No alerts file. Run `make alerts`." />
      {rows.length > 0 && (
        <table className="list">
          <thead>
            <tr>
              <th>Level</th>
              <th>Rule</th>
              <th>Host / user</th>
              <th>Time</th>
              <th>Techniques</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {rows.map((a) => (
              <tr key={a.alert_id}>
                <td>
                  <span className={`lvl l-${a.level}`}>{a.level}</span>
                </td>
                <td>
                  {a.rule_title}
                  <div className="muted small">{a.alert_id}</div>
                </td>
                <td>
                  {a.host_id ?? "-"}
                  {a.user_id && <span className="muted"> / {a.user_id}</span>}
                </td>
                <td>
                  <When ts={a.timestamp_utc} />
                </td>
                <td className="small">{a.techniques.join(", ")}</td>
                <td>
                  <button disabled={busy !== null} onClick={() => start({ alert_id: a.alert_id })}>
                    {busy === a.alert_id ? "Starting…" : "Investigate"}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {scenarios.data && scenarios.data.length > 0 && (
        <>
          <h3>Scenarios</h3>
          <p className="muted">Hand-written investigation tasks with ground truth, used for evaluation.</p>
          <table className="list">
            <tbody>
              {scenarios.data.map((s) => (
                <tr key={s.scenario_id}>
                  <td>{s.scenario_id}</td>
                  <td>
                    {s.title}
                    <div className="muted small">
                      {s.split} · {s.provenance}
                    </div>
                  </td>
                  <td>
                    <button disabled={busy !== null} onClick={() => start({ scenario_id: s.scenario_id })}>
                      {busy === s.scenario_id ? "Starting…" : "Investigate"}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </>
  );
}
