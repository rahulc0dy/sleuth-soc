import { FileText, GitBranch, ListTree, MessageSquare, Waypoints } from "lucide-react";
import { useState, type ReactNode } from "react";
import type { EvidenceItem, Verdict } from "../types";
import { EntityGraph } from "./EntityGraph";
import { EvidenceTimeline } from "./EvidenceTimeline";
import { Markdown } from "./Markdown";
import { toneOf } from "./Verdict";

/** Verdict scope as entity keys (host:W05, user:U22, ...) to highlight in the graph. */
export function scopeKeys(v: Verdict | null | undefined): string[] {
  if (!v) return [];
  const s = v.scope;
  return [
    ...s.hosts.map((x) => `host:${x}`),
    ...s.users.map((x) => `user:${x}`),
    ...s.ips.map((x) => `ip:${x}`),
    ...s.domains.map((x) => `domain:${x}`),
    ...s.processes.map((x) => `process:${x}`),
  ];
}

export function labelsFrom(entities: { entity_type: string; entity_id: string; label: string | null }[] | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const e of entities ?? []) if (e.label) out[`${e.entity_type}:${e.entity_id}`] = e.label;
  return out;
}

type Extra = { key: string; label: string; content: ReactNode };

/** Graph / timeline / report tabs shared by the case and run pages. */
export function InvestigationTabs({
  evidence,
  labels,
  verdict,
  report,
  extra = [],
}: {
  evidence: EvidenceItem[];
  labels: Record<string, string>;
  verdict: Verdict | null | undefined;
  report: string | null | undefined;
  extra?: Extra[];
}) {
  const [tab, setTab] = useState("graph");
  const tone = toneOf(verdict?.disposition);
  const icons: Record<string, ReactNode> = {
    graph: <Waypoints size={14} />,
    timeline: <GitBranch size={14} />,
    report: <FileText size={14} />,
    tools: <ListTree size={14} />,
    llm: <MessageSquare size={14} />,
  };
  const tabs = [
    { key: "graph", label: `Entity graph` },
    { key: "timeline", label: `Timeline (${evidence.length})` },
    { key: "report", label: "Report" },
    ...extra.map(({ key, label }) => ({ key, label })),
  ];
  return (
    <section className="panel">
      <div className="panel-head">
        <div className="tabs" role="tablist">
          {tabs.map((t) => (
            <button key={t.key} role="tab" aria-selected={tab === t.key} className={tab === t.key ? "active" : ""} onClick={() => setTab(t.key)}>
              {icons[t.key]}
              {t.label}
            </button>
          ))}
        </div>
      </div>
      {tab === "graph" && <EntityGraph records={evidence} labels={labels} scope={scopeKeys(verdict)} tone={tone} />}
      {tab === "timeline" && <EvidenceTimeline records={evidence} cited={verdict?.evidence_ids ?? []} tone={tone} />}
      {tab === "report" && (report ? <Markdown text={report} /> : <div className="empty">No report saved.</div>)}
      {extra.map((x) => tab === x.key && <div key={x.key}>{x.content}</div>)}
    </section>
  );
}
