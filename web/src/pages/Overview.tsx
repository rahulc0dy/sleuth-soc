import { AlertTriangle, BookOpen, Brain, Database, FolderOpen, ShieldAlert, ShieldCheck, ShieldOff, Siren } from "lucide-react";
import type { ReactNode } from "react";
import { api } from "../api";
import { AlertsOverTime, DispositionMix } from "../components/Charts";
import { DispositionBadge } from "../components/Verdict";
import { useLoad } from "../hooks";
import type { CaseSummary } from "../types";
import { Panel, PageHead, When } from "./common";

function Stat({ label, value, sub, tile, icon }: { label: string; value: ReactNode; sub: ReactNode; tile?: string; icon: ReactNode }) {
  return (
    <div className="stat" style={tile ? ({ "--tile": tile } as React.CSSProperties) : undefined}>
      <div className="eyebrow">{label}</div>
      <div className="value">{value}</div>
      <div className="sub">{sub}</div>
      <span className="icon" aria-hidden>
        {icon}
      </span>
    </div>
  );
}

export function OverviewPage() {
  const cases = useLoad(api.cases, "cases");
  const alerts = useLoad(api.alerts, "alerts");
  const health = useLoad(api.health, "health");
  const runs = useLoad(api.runs, "runs");

  const cs: CaseSummary[] = cases.data ?? [];
  const escalated = cs.filter((c) => c.escalate);
  const tp = cs.filter((c) => c.disposition === "true_positive").length;
  const benignClosed = cs.filter((c) => !c.escalate && (c.disposition === "benign_true_positive" || c.disposition === "false_positive")).length;
  const notInvestigated = cs.filter((c) => c.status === "not_investigated").length;
  const al = alerts.data ?? [];
  const highAlerts = al.filter((a) => a.level === "critical" || a.level === "high").length;
  const h = health.data;
  const ctx = h?.context as Record<string, number | string | null> | null | undefined;

  return (
    <div className="sheet">
      <PageHead
        crumb="Workspace / Overview"
        title="Triage overview"
        tags={
          <>
            <span className="badge green">investigates and recommends</span>
            <span className="badge violet">a person decides</span>
            <span className="faint small">every verdict cites the records it rests on</span>
          </>
        }
      >
        <a className="btn primary" href="#/alerts">
          Investigate an alert
        </a>
      </PageHead>

      <div className="stats">
        <Stat label="Alerts" value={al.length} sub={`${highAlerts} critical or high`} tile="var(--blue)" icon={<Siren size={15} />} />
        <Stat label="Cases" value={cs.length} sub="alerts with a verdict" tile="var(--violet)" icon={<FolderOpen size={15} />} />
        <Stat label="Needs a person" value={escalated.length} sub="escalated cases" tile="var(--rose)" icon={<AlertTriangle size={15} />} />
        <Stat label="True positives" value={tp} sub="confirmed malicious" tile="var(--rose)" icon={<ShieldAlert size={15} />} />
        <Stat label="Closed as benign" value={benignClosed} sub="no escalation needed" tile="var(--blue)" icon={<ShieldCheck size={15} />} />
        <Stat label="Not investigated" value={notInvestigated} sub="failed closed, escalated" tile="var(--orange)" icon={<ShieldOff size={15} />} />
      </div>

      <div className="with-aside" style={{ gridTemplateColumns: "minmax(0, 1fr) 340px" }}>
        <div className="stack">
          <Panel title="Alerts over time">
            {alerts.error ? <p className="error">{alerts.error}</p> : <AlertsOverTime alerts={al} />}
          </Panel>
          <div className="grid-2">
            <Panel title="Verdicts">
              <DispositionMix cases={cs} />
            </Panel>
            <Panel title="Recent runs" right={<a href="#/runs" className="small">All runs</a>}>
              {(runs.data ?? []).slice(0, 5).map((r) => (
                <div key={r.run_id} className="conn" style={{ gridTemplateColumns: "1fr auto" }}>
                  <div style={{ minWidth: 0 }}>
                    <a href={`#/runs/${encodeURIComponent(r.run_id)}`} className="mono small" style={{ display: "block", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {r.run_id}
                    </a>
                    <span className="faint small">
                      {r.agent_name} · <When ts={r.saved_at_utc} />
                    </span>
                  </div>
                  <DispositionBadge value={r.disposition} />
                </div>
              ))}
              {!runs.data?.length && <div className="empty">No runs yet.</div>}
            </Panel>
          </div>
        </div>

        <div className="stack">
          <Panel title={`Needs a person (${escalated.length})`} right={<a href="#/cases" className="small">All cases</a>}>
            <div className="queue">
              {escalated.slice(0, 6).map((c) => (
                <div className="qitem" key={c.alert_id}>
                  <span className="t">{c.rule_title ?? c.alert_id}</span>
                  <a href={`#/cases/${encodeURIComponent(c.alert_id)}`} className="small">
                    Open
                  </a>
                  <span className="faint small">
                    {c.host_id ?? "?"}
                    {c.user_id && ` / ${c.user_id}`} · <When ts={c.created_utc} />
                  </span>
                  <DispositionBadge value={c.disposition} />
                </div>
              ))}
              {!escalated.length && <div className="empty">Nothing waiting. Escalated cases appear here.</div>}
            </div>
          </Panel>

          <Panel title="Connectors">
            <Connector
              icon={<Database size={16} />}
              name={h?.siem ? `SIEM · ${h.siem.kind}` : "Alert file"}
              detail={h?.siem ? h.siem.alert_index ?? "default alert index" : "data/alerts.jsonl"}
              on={h?.siem ? true : Boolean(h?.alerts_loaded)}
            />
            <Connector
              icon={<BookOpen size={16} />}
              name="Organisation context"
              detail={ctx ? `${ctx.assets ?? 0} assets · ${ctx.identities ?? 0} identities · ${ctx.allowlist ?? 0} allowlist · ${ctx.cases ?? 0} past cases` : "not configured"}
              on={Boolean(ctx)}
            />
            <Connector
              icon={<Brain size={16} />}
              name="Model"
              detail={h ? `${h.model_name}${h.fallback_models.length ? ` (+${h.fallback_models.length} fallback)` : ""}` : "…"}
              on={Boolean(h)}
            />
            <Connector icon={<Database size={16} />} name="Telemetry DB" detail={h?.db_exists ? "ready" : "missing: run make data"} on={Boolean(h?.db_exists)} />
          </Panel>
        </div>
      </div>
    </div>
  );
}

function Connector({ icon, name, detail, on }: { icon: ReactNode; name: string; detail: string; on: boolean }) {
  return (
    <div className="conn">
      <span className="ic">{icon}</span>
      <div style={{ minWidth: 0 }}>
        <div style={{ fontWeight: 600, fontSize: 13 }}>{name}</div>
        <div className="faint small" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
          {detail}
        </div>
      </div>
      <span className={on ? "state-on" : "state-off"}>{on ? "ACTIVE" : "OFF"}</span>
    </div>
  );
}
