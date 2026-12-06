import type { EvidenceItem } from "../types";
import { useOpenCitation } from "./Citations";
import { TONE_COLOR, type Tone } from "./EntityGraph";
import { useTooltip } from "./Tooltip";

const TABLE_LABEL: Record<string, string> = {
  auth_events: "Logons",
  process_events: "Processes",
  network_events: "Network",
  dns_events: "DNS",
};

function laneOf(table: string): string {
  return table.startsWith("context_") ? "Context" : TABLE_LABEL[table] ?? table;
}

/** Evidence records on a time axis, one lane per source. Cited records are larger and ringed. */
export function EvidenceTimeline({ records, cited = [], tone = "neutral" }: { records: EvidenceItem[]; cited?: string[]; tone?: Tone }) {
  const tip = useTooltip();
  const open = useOpenCitation();
  const pts = records
    .map((r) => ({ r, t: Date.parse(r.timestamp_utc) }))
    .filter((p) => !Number.isNaN(p.t));
  if (!pts.length) return <div className="empty">No timed evidence.</div>;
  const citedSet = new Set(cited);
  const lanes = [...new Set(pts.map((p) => laneOf(p.r.source_table)))].sort((a, b) =>
    a === "Context" ? 1 : b === "Context" ? -1 : a.localeCompare(b),
  );
  const min = Math.min(...pts.map((p) => p.t));
  const max = Math.max(...pts.map((p) => p.t));
  const span = Math.max(max - min, 60_000);
  const W = 760;
  const padL = 92;
  const padR = 16;
  const laneH = 34;
  const H = lanes.length * laneH + 26;
  const x = (t: number) => padL + ((t - min) / span) * (W - padL - padR);
  const ring = TONE_COLOR[tone];
  const fmt = (t: number) => new Date(t).toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });

  return (
    <div className="chart">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Evidence over time">
        {lanes.map((lane, i) => (
          <g key={lane}>
            <line className="grid" x1={padL} x2={W - padR} y1={i * laneH + laneH / 2} y2={i * laneH + laneH / 2} />
            <text className="axis" x={0} y={i * laneH + laneH / 2 + 4}>
              {lane}
            </text>
          </g>
        ))}
        {[min, min + span / 2, min + span].map((t, i) => (
          <text key={i} className="axis" x={x(t)} y={H - 4} textAnchor={i === 0 ? "start" : i === 2 ? "end" : "middle"}>
            {fmt(t)}
          </text>
        ))}
        {pts.map(({ r, t }) => {
          const isCited = citedSet.has(r.source_record_id);
          const cy = lanes.indexOf(laneOf(r.source_table)) * laneH + laneH / 2;
          return (
            <circle
              key={r.source_record_id}
              cx={x(t)}
              cy={cy}
              r={isCited ? 6 : 4}
              strokeWidth={isCited ? 1.6 : 1.2}
              style={{ cursor: "pointer", fill: isCited ? ring : "var(--well)", stroke: "var(--ink-2)" }}
              onClick={() => open(r.source_record_id)}
              onMouseMove={(e) =>
                tip.show(
                  e,
                  <>
                    <b className="mono">{r.source_record_id}</b>
                    {isCited && <span className="faint"> · cited in verdict</span>}
                    <div className="tt-row" style={{ display: "block" }}>
                      {r.observed_fact}
                    </div>
                    <div className="faint small" style={{ marginTop: 4 }}>
                      {r.timestamp_utc} · click to open
                    </div>
                  </>,
                )
              }
              onMouseLeave={tip.hide}
            />
          );
        })}
      </svg>
      <div className="legend" style={{ marginTop: 6 }}>
        <span>
          <span className="sw" style={{ background: ring, borderRadius: "50%" }} />
          Cited in the verdict
        </span>
        <span>
          <span className="sw" style={{ background: "var(--well)", borderRadius: "50%" }} />
          Other evidence
        </span>
      </div>
      {tip.node}
    </div>
  );
}
