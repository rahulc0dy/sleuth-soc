import type { Disposition, Verdict } from "../types";
import { RecordId } from "./Citations";

const LABEL: Record<Disposition, string> = {
  true_positive: "True positive",
  benign_true_positive: "Benign true positive",
  false_positive: "False positive",
  undetermined: "Undetermined",
};

export function DispositionBadge({ value }: { value: Disposition | null | undefined }) {
  if (!value) return <span className="badge">-</span>;
  return <span className={`badge d-${value}`}>{LABEL[value] ?? value}</span>;
}

export function EscalateBadge({ value }: { value: boolean | null | undefined }) {
  if (value == null) return null;
  return value ? <span className="badge esc">Escalate</span> : <span className="badge quiet">No escalation</span>;
}

export function VerdictCard({ v }: { v: Verdict }) {
  const scope = Object.entries(v.scope).filter(([, xs]) => xs.length > 0);
  const overridden = v.model_disposition && v.model_disposition !== v.disposition;
  return (
    <section className="card verdict">
      <div className="row gap">
        <DispositionBadge value={v.disposition} />
        <span className={`badge c-${v.confidence}`}>{v.confidence} confidence</span>
        <EscalateBadge value={v.escalate} />
        {v.status === "not_investigated" && <span className="badge esc">Not investigated</span>}
      </div>
      <p className="summary">{v.summary || <span className="muted">No summary.</span>}</p>
      {v.error && <p className="error">Error: {v.error}</p>}
      {overridden && (
        <p className="note">
          The model said <b>{v.model_disposition}</b>; the deterministic checks changed it. See the checks below.
        </p>
      )}
      <dl className="facts">
        <dt>Claims</dt>
        <dd>
          {v.claims_verified}/{v.claims_total} verified
          {v.claims_unsupported > 0 && <span className="warn"> · {v.claims_unsupported} unsupported</span>}
        </dd>
        <dt>Stop</dt>
        <dd>
          {v.stop_reason ?? "-"}
          {v.resolution_status && <> · resolution {v.resolution_status}</>}
        </dd>
        <dt>Effort</dt>
        <dd>
          {v.tool_calls} tool calls · {v.cost.total_tokens.toLocaleString()} tokens · {v.elapsed_seconds.toFixed(1)} s ·{" "}
          {v.cost.cost_usd == null ? "cost unknown" : `$${v.cost.cost_usd.toFixed(4)}`}
        </dd>
        {scope.length > 0 && (
          <>
            <dt>Scope</dt>
            <dd>
              {scope.map(([k, xs]) => (
                <div key={k}>
                  <span className="muted">{k}:</span> {xs.join(", ")}
                </div>
              ))}
            </dd>
          </>
        )}
        {v.evidence_ids.length > 0 && (
          <>
            <dt>Evidence</dt>
            <dd className="ids">
              {v.evidence_ids.map((id) => (
                <RecordId key={id} id={id} />
              ))}
            </dd>
          </>
        )}
      </dl>
      <List title="Checks applied" items={v.checks} />
      <List title="Gaps" items={v.gaps} />
      <List title="Next steps for the analyst" items={v.next_steps} />
      {v.audit_head && (
        <p className="muted small">
          Audit chain head <code>{v.audit_head.slice(0, 16)}…</code>
        </p>
      )}
    </section>
  );
}

function List({ title, items }: { title: string; items: string[] }) {
  if (!items.length) return null;
  return (
    <>
      <h4>{title}</h4>
      <ul>
        {items.map((x, i) => (
          <li key={i}>{x}</li>
        ))}
      </ul>
    </>
  );
}
