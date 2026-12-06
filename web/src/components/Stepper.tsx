import { X } from "lucide-react";
import type { AgentEvent, RunDetail } from "../types";

// Organisation-context lookups (prefetched or called by the agent), as opposed to telemetry queries.
const CONTEXT_TOOL = /^(lookup_|get_runbook|check_allowlist|find_similar)/;

/** "search_auth_events" -> "auth events": short enough to sit under a step. */
function shortName(tool: string): string {
  return tool.replace(/^(search_|get_|lookup_|find_|check_)/, "").replace(/_/g, " ");
}

export interface Step {
  label: string;
  detail: string;
  kind: "ctx" | "done" | "fail";
}

/** Steps from a saved run's tool history. */
export function stepsFromRun(fs: RunDetail["final_state"] | undefined): Step[] {
  return (fs?.tool_history ?? []).map((t) => ({
    label: t.tool_name,
    detail: `${JSON.stringify(t.arguments)} → ${t.ok ? `${t.row_count} rows` : t.error ?? "failed"}`,
    kind: !t.ok ? "fail" : CONTEXT_TOOL.test(t.tool_name) ? "ctx" : "done",
  }));
}

/** Steps from live events: context prefetches, then the agent's tool calls. */
export function stepsFromEvents(events: AgentEvent[]): Step[] {
  return events
    .filter((e) => e.type === "prefetch" || e.type === "tool_call")
    .map((e) => ({
      label: String(e.data.tool_name),
      detail: `${JSON.stringify(e.data.arguments)} → ${e.data.ok === false ? e.data.error ?? "failed" : `${e.data.row_count} rows`}`,
      kind: e.data.ok === false ? "fail" : e.type === "prefetch" || CONTEXT_TOOL.test(String(e.data.tool_name)) ? "ctx" : "done",
    }));
}

/** The investigation's queries as a numbered stepper along the bottom of the sheet. */
export function Stepper({ steps, live = false }: { steps: Step[]; live?: boolean }) {
  return (
    <div>
      <div className="row between" style={{ marginBottom: 8 }}>
        <span className="eyebrow">
          In this investigation <span className="faint">· {steps.length} steps</span>
        </span>
        <span className="legend">
          <span>
            <span className="sw" style={{ background: "var(--violet)" }} />
            context
          </span>
          <span>
            <span className="sw" style={{ background: "var(--green)" }} />
            telemetry query
          </span>
          <span>
            <span className="sw" style={{ background: "var(--rose)" }} />
            failed
          </span>
        </span>
      </div>
      {!steps.length ? (
        <div className="faint small">{live ? "Waiting for the first query…" : "No tool calls recorded."}</div>
      ) : (
        <ol className="stepper" style={{ margin: 0, listStyle: "none" }}>
          {steps.map((s, i) => (
            <li key={i} className={`step ${s.kind}${live && i === steps.length - 1 ? " current" : ""}`} title={`${s.label} ${s.detail}`}>
              <span className="num">{s.kind === "fail" ? <X size={12} /> : i + 1}</span>
              <span className="lbl">{shortName(s.label)}</span>
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}
