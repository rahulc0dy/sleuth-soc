import { AlertTriangle, CheckCircle2, CircleHelp, ShieldAlert, ShieldCheck } from "lucide-react";
import type { Disposition, Verdict } from "../types";
import { ConfidenceMeter } from "./Charts";
import { RecordId } from "./Citations";
import type { Tone } from "./EntityGraph";

const LABEL: Record<Disposition, string> = {
  true_positive: "True positive",
  benign_true_positive: "Benign true positive",
  false_positive: "False positive",
  undetermined: "Undetermined",
};

const STAMP: Record<Tone, string> = { malicious: "mal", benign: "ben", neutral: "und" };

export function toneOf(d: Disposition | null | undefined): Tone {
  if (d === "true_positive") return "malicious";
  if (d === "benign_true_positive" || d === "false_positive") return "benign";
  return "neutral";
}

export function DispositionBadge({ value }: { value: Disposition | null | undefined }) {
  if (!value) return <span className="badge quiet">pending</span>;
  const Icon = value === "true_positive" ? ShieldAlert : value === "undetermined" ? CircleHelp : ShieldCheck;
  return (
    <span className={`badge d-${value}`}>
      <Icon size={13} aria-hidden />
      {LABEL[value] ?? value}
    </span>
  );
}

export function EscalateBadge({ value }: { value: boolean | null | undefined }) {
  if (value == null) return null;
  return value ? (
    <span className="badge esc">
      <AlertTriangle size={13} aria-hidden /> Escalate
    </span>
  ) : (
    <span className="badge quiet">
      <CheckCircle2 size={13} aria-hidden /> No escalation
    </span>
  );
}

/** The verdict for the right-hand column. Next steps render separately as a checklist. */
export function VerdictCard({ v }: { v: Verdict }) {
  const scope = Object.entries(v.scope).filter(([, xs]) => xs.length > 0);
  const overridden = v.model_disposition && v.model_disposition !== v.disposition;
  return (
    <section className="panel verdict">
      <div className="panel-head">
        <h3>Verdict</h3>
        <span className={`stamp ${STAMP[toneOf(v.disposition)]}`}>{v.escalate ? "escalate" : "close"}</span>
      </div>
      <div className="row gap wrap">
        <DispositionBadge value={v.disposition} />
        <EscalateBadge value={v.escalate} />
        {v.status === "not_investigated" && <span className="badge esc">Not investigated</span>}
        <span className="grow" />
        <span className="row gap small muted">
          <ConfidenceMeter value={v.confidence} /> {v.confidence}
        </span>
      </div>
      <p className="summary">{v.summary || <span className="faint">No summary.</span>}</p>
      {v.error && <p className="error">Error: {v.error}</p>}
      {overridden && (
        <p className="note">
          The model said <b>{v.model_disposition}</b>; the code's checks changed it (see below).
        </p>
      )}
      <dl className="facts">
        <dt>Claims</dt>
        <dd>
          {v.claims_verified}/{v.claims_total} verified
          {v.claims_unsupported > 0 && <span className="warn"> · {v.claims_unsupported} unsupported</span>}
          {v.claims_checked === false && <span className="warn"> · not checked against records</span>}
        </dd>
        <dt>Stop</dt>
        <dd>
          {v.stop_reason ?? "-"}
          {v.resolution_status && <span className="faint"> · resolution {v.resolution_status}</span>}
        </dd>
        <dt>Effort</dt>
        <dd>
          {v.agent_name && <>{v.agent_name} · </>}
          {v.tool_calls} tool calls · {v.cost.total_tokens.toLocaleString()} tokens · {v.elapsed_seconds.toFixed(1)} s ·{" "}
          {v.cost.cost_usd == null ? "cost unknown" : `$${v.cost.cost_usd.toFixed(4)}`}
        </dd>
        {scope.length > 0 && (
          <>
            <dt>Scope</dt>
            <dd>
              {scope.map(([k, xs]) => (
                <div key={k}>
                  <span className="faint">{k}:</span> <span className="mono">{xs.join(", ")}</span>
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
      <List title="Checks the code applied" items={v.checks} />
      <List title="Gaps" items={v.gaps} />
      {v.audit_head && (
        <p className="faint small" style={{ marginTop: 14 }}>
          Audit chain head <code>{v.audit_head.slice(0, 16)}…</code>
        </p>
      )}
    </section>
  );
}

function List({ title, items }: { title: string; items: string[] }) {
  if (!items.length) return null;
  return (
    <div className="sect">
      <div className="eyebrow">{title}</div>
      <ul className="clean">
        {items.map((x, i) => (
          <li key={i}>{x}</li>
        ))}
      </ul>
    </div>
  );
}
