import type { Hypothesis } from "../types";
import { RecordId } from "./Citations";

export function HypothesisBoard({ items }: { items: Hypothesis[] }) {
  if (!items.length) return <p className="muted">No hypotheses recorded.</p>;
  return (
    <div className="hyps">
      {items.map((h) => (
        <div key={h.hypothesis_id} className={`hyp s-${h.status}`}>
          <div className="row between">
            <b>{h.hypothesis_id}</b>
            <span className="badge">{h.status}</span>
          </div>
          <p>{h.statement}</p>
          <div className="small muted">
            support {h.support_score.toFixed(2)} · contradict {h.contradict_score.toFixed(2)}
          </div>
          {h.evidence_for.length > 0 && (
            <div className="ids small">
              for: {h.evidence_for.map((id) => <RecordId key={id} id={id} />)}
            </div>
          )}
          {h.evidence_against.length > 0 && (
            <div className="ids small">
              against: {h.evidence_against.map((id) => <RecordId key={id} id={id} />)}
            </div>
          )}
        </div>
      ))}
    </div>
  );
}
