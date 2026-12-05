import { useEffect, useState } from "react";
import { api } from "../api";
import { RecordId } from "../components/Citations";
import { HypothesisBoard } from "../components/Hypotheses";
import { VerdictCard } from "../components/Verdict";
import type { AgentEvent, Hypothesis, JobInfo } from "../types";

/** Live view of one investigation, fed by long-polling /api/jobs/{id}/events. */
export function JobPage({ jobId }: { jobId: string }) {
  const [job, setJob] = useState<JobInfo | null>(null);
  const [events, setEvents] = useState<AgentEvent[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    let after = -1;
    setEvents([]);
    (async () => {
      while (live) {
        try {
          const r = await api.jobEvents(jobId, after, 20);
          if (!live) return;
          setJob(r.job);
          if (r.events.length) {
            after = r.events[r.events.length - 1].seq;
            setEvents((prev) => [...prev, ...r.events]);
          }
          if ((r.job.status === "finished" || r.job.status === "failed") && !r.events.length) return;
        } catch (e) {
          if (!live) return;
          setError(e instanceof Error ? e.message : String(e));
          await new Promise((res) => setTimeout(res, 3000));
        }
      }
    })();
    return () => {
      live = false;
    };
  }, [jobId]);

  const hyps = [...events].reverse().find((e) => e.type === "hypotheses")?.data.hypotheses as Hypothesis[] | undefined;
  const resolution = [...events].reverse().find((e) => e.type === "resolution_check")?.data;
  const done = job?.status === "finished" || job?.status === "failed";

  return (
    <>
      <h2>
        Investigation {job ? <span className={`badge j-${job.status}`}>{job.status}</span> : null}
      </h2>
      {job && (
        <p className="muted">
          {job.agent} · {job.investigation_id}
          {job.run_id && done && (
            <>
              {" "}· <a href={`#/runs/${encodeURIComponent(job.run_id)}`}>full run</a>
            </>
          )}
        </p>
      )}
      {error && <p className="error">{error}</p>}
      {job?.error && <p className="error">{job.error}</p>}
      {job?.verdict && <VerdictCard v={job.verdict} />}
      <div className="grid2">
        <section className="card">
          <h3>Timeline</h3>
          {!events.length && <p className="muted">{done ? "No events." : "Waiting for the agent…"}</p>}
          <ol className="events">
            {events.map((e) => (
              <EventRow key={e.seq} e={e} />
            ))}
          </ol>
        </section>
        <div>
          <section className="card">
            <h3>Hypotheses</h3>
            <HypothesisBoard items={hyps ?? []} />
          </section>
          {resolution && (
            <section className="card">
              <h3>Resolution check</h3>
              <p>
                <span className="badge">{String(resolution.status)}</span> {String(resolution.reason ?? "")}
              </p>
            </section>
          )}
        </div>
      </div>
    </>
  );
}

function EventRow({ e }: { e: AgentEvent }) {
  const d = e.data;
  let body: React.ReactNode;
  switch (e.type) {
    case "run_started":
      body = <>Started with {String(d.model_name)}</>;
      break;
    case "prefetch":
    case "tool_call":
      body = (
        <>
          <code>{String(d.tool_name)}</code> {d.ok ? `${d.row_count} rows` : <span className="error">failed</span>}
          {d.truncated && <span className="warn"> (truncated)</span>}
          <div className="muted small args">{JSON.stringify(d.arguments)}</div>
          {Array.isArray(d.source_record_ids) && d.source_record_ids.length > 0 && (
            <div className="ids small">
              {(d.source_record_ids as string[]).slice(0, 12).map((id) => (
                <RecordId key={id} id={id} />
              ))}
            </div>
          )}
        </>
      );
      break;
    case "llm_call":
      body = (
        <>
          LLM call to {String(d.model_name)}, {String(d.total_tokens)} tokens
        </>
      );
      break;
    case "reasoning":
      body = <span className="reasoning">{String(d.text)}</span>;
      break;
    case "hypotheses":
      body = <>Hypotheses updated ({(d.hypotheses as unknown[]).length})</>;
      break;
    case "resolution_check":
      body = (
        <>
          Resolution: <b>{String(d.status)}</b> {String(d.reason ?? "")}
        </>
      );
      break;
    case "run_finished":
      body = (
        <>
          Finished: <b>{String(d.stop_reason)}</b> {d.stop_detail ? `(${String(d.stop_detail)})` : ""}
        </>
      );
      break;
    default:
      body = <span className="muted small">{JSON.stringify(d)}</span>;
  }
  return (
    <li className={`ev ev-${e.type}`}>
      <span className="evtype">{e.type.replace(/_/g, " ")}</span>
      <div>{body}</div>
    </li>
  );
}
