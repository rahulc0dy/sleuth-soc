import type { Alert, CaseSummary, Disposition } from "../types";
import { useTooltip } from "./Tooltip";

// Validated on both paper surfaces (see styles.css): red, amber, blue; neutral
// last. Colours are CSS variables so the dark theme gets its own steps. Every
// use is labelled and outlined, because light amber is under 3:1 on paper.
export const DISPOSITION_STYLE: Record<Disposition, { label: string; color: string }> = {
  true_positive: { label: "True positive", color: "var(--d-mal)" },
  undetermined: { label: "Undetermined", color: "var(--d-und)" },
  benign_true_positive: { label: "Benign true positive", color: "var(--d-ben)" },
  false_positive: { label: "False positive", color: "var(--d-fp)" },
};
const DISPOSITION_ORDER: Disposition[] = ["true_positive", "undetermined", "benign_true_positive", "false_positive"];

/** Share of cases per disposition: a segmented bar with a labelled legend (counts and %). */
export function DispositionMix({ cases }: { cases: CaseSummary[] }) {
  const tip = useTooltip();
  const total = cases.length;
  const counts = DISPOSITION_ORDER.map((d) => ({ d, n: cases.filter((c) => c.disposition === d).length }));
  if (!total) return <div className="empty">No cases yet.</div>;
  return (
    <div className="chart">
      <div className="segbar" role="img" aria-label="Cases by disposition">
        {counts
          .filter((c) => c.n > 0)
          .map(({ d, n }) => (
            <span
              key={d}
              style={{ flex: n, background: DISPOSITION_STYLE[d].color }}
              onMouseMove={(e) =>
                tip.show(
                  e,
                  <>
                    <b>{DISPOSITION_STYLE[d].label}</b>
                    <div className="tt-row">
                      cases <b>{n}</b>
                    </div>
                  </>,
                )
              }
              onMouseLeave={tip.hide}
            />
          ))}
      </div>
      <div className="seglegend">
        {counts.map(({ d, n }) => (
          <div key={d}>
            <span className="swatch" style={{ background: DISPOSITION_STYLE[d].color }} />
            {DISPOSITION_STYLE[d].label}
            <b>{n}</b>
            <span className="pct">{Math.round((n / total) * 100)}%</span>
          </div>
        ))}
      </div>
      {tip.node}
    </div>
  );
}

type SevGroup = "high" | "medium" | "low";
const SEV: Record<SevGroup, { label: string; color: string }> = {
  high: { label: "Critical / high", color: "var(--d-mal)" },
  medium: { label: "Medium", color: "var(--d-und)" },
  low: { label: "Low / info", color: "var(--d-fp)" },
};
const SEV_STACK: SevGroup[] = ["low", "medium", "high"]; // bottom to top

function sevGroup(level: string): SevGroup {
  if (level === "critical" || level === "high") return "high";
  if (level === "medium") return "medium";
  return "low";
}

const HOUR = 3600_000;
const STEPS = [HOUR, 3 * HOUR, 6 * HOUR, 12 * HOUR, 24 * HOUR, 7 * 24 * HOUR];

function fmtBucket(t: number, step: number): string {
  const d = new Date(t);
  return step >= 24 * HOUR
    ? d.toLocaleDateString(undefined, { month: "short", day: "numeric" })
    : d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

/** Alerts per time bucket, stacked by severity, with a per-column hover tooltip. */
export function AlertsOverTime({ alerts, height = 170 }: { alerts: Alert[]; height?: number }) {
  const tip = useTooltip();
  const times = alerts.map((a) => Date.parse(a.timestamp_utc)).filter((t) => !Number.isNaN(t));
  if (!times.length) return <div className="empty">No alerts loaded.</div>;
  const min = Math.min(...times);
  const max = Math.max(...times);
  const step = STEPS.find((s) => (max - min) / s <= 40) ?? STEPS[STEPS.length - 1];
  const start = Math.floor(min / step) * step;
  const n = Math.max(1, Math.floor((max - start) / step) + 1);
  const buckets = Array.from({ length: n }, (_, i) => ({ t: start + i * step, high: 0, medium: 0, low: 0 }));
  for (const a of alerts) {
    const t = Date.parse(a.timestamp_utc);
    if (Number.isNaN(t)) continue;
    buckets[Math.min(n - 1, Math.floor((t - start) / step))][sevGroup(a.level)] += 1;
  }
  const peak = Math.max(...buckets.map((b) => b.high + b.medium + b.low));
  const W = 720;
  const padL = 28;
  const padB = 22;
  const plotH = height - padB - 6;
  const colW = (W - padL) / n;
  const barW = Math.max(3, Math.min(22, colW - 4));
  const y = (v: number) => plotH - (v / peak) * plotH + 6;
  const ticks = [0, Math.ceil(peak / 2), peak].filter((v, i, xs) => xs.indexOf(v) === i);
  const labelEvery = Math.ceil(n / 6);

  return (
    <div className="chart">
      <div className="legend" style={{ marginBottom: 8 }}>
        {(["high", "medium", "low"] as SevGroup[]).map((g) => (
          <span key={g}>
            <span className="sw" style={{ background: SEV[g].color }} />
            {SEV[g].label}
          </span>
        ))}
        <span className="faint" style={{ marginLeft: "auto" }}>
          {alerts.length} alerts · per {step >= 24 * HOUR ? `${step / (24 * HOUR)} day` : `${step / HOUR} h`}
        </span>
      </div>
      <svg viewBox={`0 0 ${W} ${height}`} role="img" aria-label="Alerts over time by severity">
        {ticks.map((v) => (
          <g key={v}>
            <line className={v === 0 ? "base" : "grid"} x1={padL} x2={W} y1={y(v)} y2={y(v)} />
            <text className="axis" x={padL - 6} y={y(v) + 3} textAnchor="end">
              {v}
            </text>
          </g>
        ))}
        {buckets.map((b, i) => {
          const x = padL + i * colW + (colW - barW) / 2;
          let acc = 0;
          return (
            <g key={b.t}>
              {SEV_STACK.map((g) => {
                const v = b[g];
                if (!v) return null;
                const y0 = y(acc);
                acc += v;
                const y1 = y(acc);
                // 2px surface gap between stacked segments
                const h = Math.max(1, y0 - y1 - 2);
                return <rect key={g} className="mark" x={x} y={y1} width={barW} height={h} rx={2} style={{ fill: SEV[g].color }} />;
              })}
              {i % labelEvery === 0 && (
                <text className="axis" x={x + barW / 2} y={height - 6} textAnchor="middle">
                  {fmtBucket(b.t, step)}
                </text>
              )}
              <rect
                className="hit"
                x={padL + i * colW}
                y={0}
                width={colW}
                height={plotH + 6}
                onMouseMove={(e) =>
                  tip.show(
                    e,
                    <>
                      <b>{fmtBucket(b.t, step)}</b>
                      {(["high", "medium", "low"] as SevGroup[]).map((g) => (
                        <div className="tt-row" key={g}>
                          <span>
                            <span className="swatch" style={{ background: SEV[g].color, marginRight: 6 }} />
                            {SEV[g].label}
                          </span>
                          <b>{b[g]}</b>
                        </div>
                      ))}
                    </>,
                  )
                }
                onMouseLeave={tip.hide}
              />
            </g>
          );
        })}
      </svg>
      {tip.node}
    </div>
  );
}

export function ConfidenceMeter({ value }: { value: string | null | undefined }) {
  const on = value === "high" ? 3 : value === "medium" ? 2 : value === "low" ? 1 : 0;
  return (
    <span className="meter" role="img" aria-label={`${value ?? "no"} confidence`} title={`${value ?? "no"} confidence`}>
      {[1, 2, 3].map((i) => (
        <i key={i} className={i <= on ? "on" : ""} />
      ))}
    </span>
  );
}
