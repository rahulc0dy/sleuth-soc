import { useEffect, useMemo, useRef, useState } from "react";
import type { EvidenceItem } from "../types";
import { RecordId } from "./Citations";
import { EntityIcon } from "./Icons";

export type Tone = "malicious" | "benign" | "neutral";

const TYPE_ORDER = ["user", "host", "process", "ip", "domain"];
const TYPE_TITLE: Record<string, string> = { user: "Users", host: "Hosts", process: "Processes", ip: "IP addresses", domain: "Domains" };
const MAX_NODE_W = 196;
const MIN_NODE_W = 118;
const NODE_H = 64;
const GAP_Y = 14;
const HEAD = 34;
const MAX_NODES = 30;

/** Mark colour for in-scope entities, by verdict tone (validated data colours). */
export const TONE_COLOR: Record<Tone, string> = { malicious: "var(--d-mal)", benign: "var(--d-ben)", neutral: "var(--d-und)" };
const TONE_WORD: Record<Tone, string> = { malicious: "true positive", benign: "benign", neutral: "undetermined" };
/** Pastel card fill for in-scope entities, by verdict tone. */
const TONE_FILL: Record<Tone, string> = { malicious: "var(--rose)", benign: "var(--blue)", neutral: "var(--orange)" };
/** Pastel tile behind each entity type's icon. */
const TYPE_TILE: Record<string, string> = { user: "var(--violet)", host: "var(--blue)", process: "var(--orange)", ip: "var(--mint)", domain: "var(--green)" };

interface Node {
  key: string;
  type: string;
  value: string;
  label: string;
  records: EvidenceItem[];
  x: number;
  y: number;
}

function split(key: string): [string, string] {
  const i = key.indexOf(":");
  return i < 0 ? ["other", key] : [key.slice(0, i), key.slice(i + 1)];
}

function short(s: string, n: number): string {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

/** Entities seen in the evidence, in columns by type, linked when one record names both. */
export function EntityGraph({
  records,
  labels = {},
  scope = [],
  tone = "neutral",
}: {
  records: EvidenceItem[];
  labels?: Record<string, string>;
  scope?: string[];
  tone?: Tone;
}) {
  const [hover, setHover] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  // Lay the columns out to fit the panel; scroll only when even narrow cards do not fit.
  const wrap = useRef<HTMLDivElement>(null);
  const [avail, setAvail] = useState(900);
  useEffect(() => {
    const el = wrap.current;
    if (!el) return;
    const ro = new ResizeObserver(([entry]) => setAvail(Math.floor(entry.contentRect.width)));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const graph = useMemo(() => {
    const scopeSet = new Set(scope.map((k) => k.toLowerCase()));
    const byKey = new Map<string, Node>();
    for (const r of records) {
      for (const key of r.entities) {
        let n = byKey.get(key);
        if (!n) {
          const [type, value] = split(key);
          n = { key, type, value, label: labels[key] ?? value, records: [], x: 0, y: 0 };
          byKey.set(key, n);
        }
        n.records.push(r);
      }
    }
    const inScope = (n: Node) => scopeSet.has(n.key.toLowerCase()) || scopeSet.has(`${n.type}:${n.label}`.toLowerCase());
    const kept = [...byKey.values()]
      .sort((a, b) => Number(inScope(b)) - Number(inScope(a)) || b.records.length - a.records.length)
      .slice(0, MAX_NODES);
    const keptKeys = new Set(kept.map((n) => n.key));
    const types = [...new Set(kept.map((n) => n.type))].sort(
      (a, b) => (TYPE_ORDER.indexOf(a) + 1 || 99) - (TYPE_ORDER.indexOf(b) + 1 || 99),
    );
    const cols = Math.max(1, types.length);
    const minGap = 22;
    const NODE_W = Math.max(MIN_NODE_W, Math.min(MAX_NODE_W, Math.floor((avail - 40 - (cols - 1) * minGap) / cols)));
    const width = Math.max(avail, cols * NODE_W + (cols - 1) * minGap + 40);
    const step = cols > 1 ? (width - 40 - NODE_W) / (cols - 1) : 0;
    let height = 0;
    types.forEach((t, ci) => {
      const col = kept.filter((n) => n.type === t).sort((a, b) => Number(inScope(b)) - Number(inScope(a)) || b.records.length - a.records.length);
      col.forEach((n, j) => {
        n.x = 20 + ci * step;
        n.y = HEAD + j * (NODE_H + GAP_Y);
      });
      height = Math.max(height, HEAD + col.length * (NODE_H + GAP_Y));
    });
    // Edges: entity pairs of different types named by the same record.
    const edges = new Map<string, { a: Node; b: Node; n: number }>();
    for (const r of records) {
      const ents = r.entities.filter((k) => keptKeys.has(k)).map((k) => byKey.get(k)!);
      for (let i = 0; i < ents.length; i++)
        for (let j = i + 1; j < ents.length; j++) {
          let [a, b] = [ents[i], ents[j]];
          if (a.type === b.type) continue;
          if (a.x > b.x) [a, b] = [b, a];
          const k = `${a.key}|${b.key}`;
          const e = edges.get(k) ?? { a, b, n: 0 };
          e.n += 1;
          edges.set(k, e);
        }
    }
    const maxCount = Math.max(1, ...kept.map((n) => n.records.length));
    return { kept, types, edges: [...edges.values()], width, height: Math.max(height + 6, 160), step, inScope, maxCount, hidden: byKey.size - kept.length, NODE_W };
  }, [records, labels, scope, avail]);

  const NODE_W = graph.NODE_W;
  if (!records.length)
    return (
      <div ref={wrap} className="empty">
        No evidence recorded yet. Entities appear here as the agent retrieves records.
      </div>
    );

  const focus = hover ?? selected;
  const linked = new Set<string>();
  if (focus) {
    linked.add(focus);
    for (const e of graph.edges) {
      if (e.a.key === focus) linked.add(e.b.key);
      if (e.b.key === focus) linked.add(e.a.key);
    }
  }
  const sel = graph.kept.find((n) => n.key === selected);

  return (
    <>
      <div className="canvas" ref={wrap}>
        <svg width={graph.width} height={graph.height} viewBox={`0 0 ${graph.width} ${graph.height}`} role="img" aria-label="Entity graph">
          {graph.types.map((t, ci) => (
            <text key={t} className="gcol" x={20 + ci * graph.step} y={18}>
              {(TYPE_TITLE[t] ?? t).toUpperCase()}
            </text>
          ))}
          {graph.edges.map((e) => {
            const x1 = e.a.x + NODE_W;
            const y1 = e.a.y + NODE_H / 2;
            const x2 = e.b.x;
            const y2 = e.b.y + NODE_H / 2;
            const dx = Math.max(40, (x2 - x1) / 2);
            const hot = focus !== null && (e.a.key === focus || e.b.key === focus);
            return (
              <path
                key={`${e.a.key}|${e.b.key}`}
                className={`gedge${hot ? " hot" : ""}${focus && !hot ? " dim" : ""}`}
                d={`M${x1},${y1} C${x1 + dx},${y1} ${x2 - dx},${y2} ${x2},${y2}`}
                strokeWidth={1 + Math.log2(e.n)}
                strokeDasharray={x2 - x1 > graph.step + NODE_W ? "4 4" : undefined}
              />
            );
          })}
          {graph.kept.map((n) => {
            const scoped = graph.inScope(n);
            const cls = ["gnode", scoped ? `scope-${tone}` : "", selected === n.key ? "selected" : "", focus && !linked.has(n.key) ? "dim" : ""]
              .filter(Boolean)
              .join(" ");
            const share = n.records.length / graph.maxCount;
            const barColor = scoped ? TONE_COLOR[tone] : "var(--ink-2)";
            return (
              <g
                key={n.key}
                className={cls}
                transform={`translate(${n.x},${n.y})`}
                onMouseEnter={() => setHover(n.key)}
                onMouseLeave={() => setHover(null)}
                onClick={() => setSelected(selected === n.key ? null : n.key)}
                role="button"
                aria-label={`${n.type} ${n.label}, ${n.records.length} records${scoped ? ", in the verdict's scope" : ""}`}
              >
                <title>{n.label !== n.value ? `${n.label} (${n.value})` : n.value}</title>
                <rect className="shadow" x={1.5} y={2.5} width={NODE_W} height={NODE_H} rx={9} />
                <rect className="card" width={NODE_W} height={NODE_H} rx={9} />
                <rect className="tile" x={10} y={9} width={20} height={20} rx={5} style={{ fill: TYPE_TILE[n.type] ?? "var(--card-2)" }} />
                <g transform="translate(14,13)" style={{ color: "var(--ink)" }}>
                  <EntityIcon type={n.type} size={12} />
                </g>
                <text className="gtype" x={37} y={23}>
                  {n.type}
                  {scoped && NODE_W >= 170 ? " · in scope" : ""}
                </text>
                {scoped && <circle cx={NODE_W - 14} cy={19} r={4.5} style={{ fill: TONE_COLOR[tone], stroke: "var(--ink)", strokeWidth: 1.2 }} />}
                <text className="glabel" x={12} y={45}>
                  {short(n.label, Math.floor((NODE_W - 24) / 7.6))}
                </text>
                <rect x={12} y={52} width={NODE_W - 64} height={4} rx={2} style={{ fill: "var(--line)" }} />
                <rect x={12} y={52} width={Math.max(4, (NODE_W - 64) * share)} height={4} rx={2} style={{ fill: barColor }} />
                <text className="gsub" x={NODE_W - 12} y={57} textAnchor="end">
                  {n.records.length} rec
                </text>
              </g>
            );
          })}
        </svg>
      </div>
      <div className="row between" style={{ marginTop: 10 }}>
        <div className="legend">
          <span>
            <span className="sw" style={{ background: TONE_FILL[tone], borderRadius: 3 }} />
            <span className="sw" style={{ background: TONE_COLOR[tone], marginLeft: -2 }} />
            In the verdict's scope ({TONE_WORD[tone]})
          </span>
          <span>Line = named together in a record (thicker = more records)</span>
        </div>
        {graph.hidden > 0 && <span className="faint small">{graph.hidden} more entities not shown</span>}
      </div>
      {sel && (
        <div className="entity-detail">
          <div className="row gap" style={{ marginBottom: 6 }}>
            <EntityIcon type={sel.type} />
            <b>{sel.label}</b>
            {sel.label !== sel.value && <span className="faint mono">{sel.value}</span>}
            <span className="faint small">· {sel.records.length} records</span>
          </div>
          {sel.records.slice(0, 12).map((r) => (
            <div className="rec" key={r.source_record_id}>
              <RecordId id={r.source_record_id} />
              <span className="muted">{r.observed_fact}</span>
            </div>
          ))}
        </div>
      )}
    </>
  );
}
