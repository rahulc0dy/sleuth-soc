import { SquareTerminal } from "lucide-react";
import { useEffect, useRef } from "react";
import type { AgentEvent } from "../types";

type Line = { t: string; tag: string; msg: string };

function describe(e: AgentEvent): Line | null {
  const d = e.data;
  const t = (e.timestamp_utc ?? "").slice(11, 19);
  switch (e.type) {
    case "run_started":
      return { t, tag: "INFO", msg: `Investigation started with ${d.model_name} (${d.agent_name})` };
    case "prefetch":
      return { t, tag: "CTX", msg: `${d.tool_name} ${JSON.stringify(d.arguments)} → ${d.row_count} rows` };
    case "tool_call":
      return d.ok
        ? { t, tag: "TOOL", msg: `${d.tool_name} ${JSON.stringify(d.arguments)} → ${d.row_count} rows${d.truncated ? " (truncated)" : ""}` }
        : { t, tag: "FAIL", msg: `${d.tool_name} failed: ${d.error ?? "error"}` };
    case "evidence":
      return { t, tag: "EVID", msg: `${(d.records as unknown[]).length} records added to the ledger` };
    case "llm_call":
      return { t, tag: "LLM", msg: `${d.model_name} · ${d.total_tokens} tokens` };
    case "reasoning":
      return { t, tag: "AGNT", msg: String(d.text) };
    case "hypotheses": {
      const hs = d.hypotheses as { hypothesis_id: string; status: string }[];
      return { t, tag: "HYP", msg: hs.map((h) => `${h.hypothesis_id}:${h.status}`).join("  ") };
    }
    case "resolution_check":
      return { t, tag: "CHECK", msg: `resolution ${d.status}: ${d.reason ?? ""}` };
    case "final_turn":
      return { t, tag: "CHECK", msg: `Final turn: ${d.reason}` };
    case "run_finished":
      return { t, tag: "DONE", msg: `Stopped: ${d.stop_reason}${d.stop_detail ? ` (${d.stop_detail})` : ""}` };
    default:
      return { t, tag: "INFO", msg: `${e.type} ${JSON.stringify(d)}` };
  }
}

/** The investigation as a scrolling log. Tags: CTX prefetch, TOOL query, EVID ledger, HYP hypotheses, CHECK code checks. */
export function Terminal({ events, live, height = 520 }: { events: AgentEvent[]; live: boolean; height?: number }) {
  const body = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const el = body.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [events.length]);
  const lines = events.map(describe).filter((l): l is Line => l !== null);
  return (
    <div className="terminal" style={{ height }}>
      <header>
        <SquareTerminal size={15} />
        <span className="eyebrow">
          Investigation log
        </span>
        <span className="grow" />
        <span className="faint small">{lines.length} events</span>
      </header>
      <div className="body" ref={body} aria-live="polite">
        {!lines.length && <div className="faint">Waiting for the agent…</div>}
        {lines.map((l, i) => (
          <div className="tline" key={i}>
            <span className="t">{l.t}</span>
            <span className={`tag tag-${l.tag === "AGNT" ? "INFO" : l.tag}`}>[{l.tag}]</span>
            <span className="msg">{l.msg}</span>
          </div>
        ))}
        {live && (
          <div className="tline">
            <span />
            <span />
            <span>
              <span className="caret" />
            </span>
          </div>
        )}
      </div>
    </div>
  );
}
