import type { Hypothesis } from "../types";
import { RecordId } from "./Citations";

/** Competing explanations with their weighted evidence for (cyan) and against (violet). */
export function HypothesisBoard({ items }: { items: Hypothesis[] }) {
  if (!items.length) return <div className="empty">No hypotheses yet.</div>;
  // Runs saved before scores existed have none: treat them as 0.
  const hs = items.map((h) => ({
    ...h,
    support_score: h.support_score ?? 0,
    contradict_score: h.contradict_score ?? 0,
    evidence_for: h.evidence_for ?? [],
    evidence_against: h.evidence_against ?? [],
  }));
  const top = Math.max(1, ...hs.flatMap((h) => [h.support_score, h.contradict_score]));
  return (
    <div className="hyps">
      {hs.map((h) => (
        <div key={h.hypothesis_id} className={`hyp s-${h.status}`}>
          <div className="row between">
            <b className="mono">{h.hypothesis_id}</b>
            <span className="badge">{h.status}</span>
          </div>
          <p>{h.statement}</p>
          <div className="scorebar" title={`support ${h.support_score.toFixed(2)} · contradict ${h.contradict_score.toFixed(2)}`}>
            <span className="against">
              <i style={{ width: `${(h.contradict_score / top) * 100}%` }} />
            </span>
            <span className="for">
              <i style={{ width: `${(h.support_score / top) * 100}%` }} />
            </span>
          </div>
          <div className="row between small faint">
            <span>against {h.contradict_score.toFixed(2)}</span>
            <span>for {h.support_score.toFixed(2)}</span>
          </div>
          {h.evidence_for.length > 0 && (
            <div className="ids small" style={{ marginTop: 6 }}>
              <span className="faint">for</span> {h.evidence_for.map((id) => <RecordId key={id} id={id} />)}
            </div>
          )}
          {h.evidence_against.length > 0 && (
            <div className="ids small" style={{ marginTop: 4 }}>
              <span className="faint">against</span> {h.evidence_against.map((id) => <RecordId key={id} id={id} />)}
            </div>
          )}
        </div>
      ))}
    </div>
  );
}
