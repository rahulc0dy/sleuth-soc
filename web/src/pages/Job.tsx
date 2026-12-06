import { useEffect, useMemo, useState } from "react";
import { api } from "../api";
import { ConfidenceMeter } from "../components/Charts";
import { EntityGraph } from "../components/EntityGraph";
import { HypothesisBoard } from "../components/Hypotheses";
import { scopeKeys } from "../components/InvestigationTabs";
import { Terminal } from "../components/Terminal";
import { Checklist } from "../components/Checklist";
import { Stepper, stepsFromEvents } from "../components/Stepper";
import { DispositionBadge, EscalateBadge, VerdictCard, toneOf } from "../components/Verdict";
import type { AgentEvent, EvidenceItem, Hypothesis, JobInfo } from "../types";
import { PageHead, Panel } from "./common";

function last(events: AgentEvent[], types: string[]): AgentEvent | undefined {
  for (let i = events.length - 1; i >= 0; i--) if (types.includes(events[i].type)) return events[i];
  return undefined;
}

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
          setError(null);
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

  const { evidence, labels } = useMemo(() => {
    const ev: EvidenceItem[] = [];
    const lb: Record<string, string> = {};
    for (const e of events)
      if (e.type === "evidence") {
        ev.push(...(e.data.records as EvidenceItem[]));
        Object.assign(lb, e.data.labels ?? {});
      }
    return { evidence: ev, labels: lb };
  }, [events]);

  const started = events.find((e) => e.type === "run_started");
  const hyps = last(events, ["hypotheses"])?.data.hypotheses as Hypothesis[] | undefined;
  const resolution = last(events, ["resolution_check"])?.data;
  const reasoning = last(events, ["reasoning"])?.data.text as string | undefined;
  const tool = last(events, ["tool_call", "prefetch"])?.data;
  const done = job?.status === "finished" || job?.status === "failed";
  const v = job?.verdict ?? null;
  const steps = stepsFromEvents(events);

  return (
    <div className="with-aside">
      <div className="sheet">
        <PageHead
          crumb={
            <>
              <a href="#/alerts">Alerts</a> / live investigation / <span className="mono">{jobId}</span>
            </>
          }
          title={job ? `Investigation ${job.investigation_id}` : "Connecting…"}
          sub={started?.data.seed_alert}
          tags={
            <>
              <span className={`badge j-${job?.status ?? "queued"}`}>
                <span className={`dot${done ? "" : " live"}`} /> {job?.status ?? "connecting"}
              </span>
              {job?.agent && <span className="badge violet">{job.agent}</span>}
              {v && <DispositionBadge value={v.disposition} />}
              {v && <EscalateBadge value={v.escalate} />}
            </>
          }
        >
          {job?.run_id && done && (
            <a className="btn primary" href={`#/runs/${encodeURIComponent(job.run_id)}`}>
              Open full run
            </a>
          )}
        </PageHead>

        <div className="strip">
          <div>
            <div className="eyebrow">Active tool</div>
            <div className="v mono">{tool ? String(tool.tool_name) : "-"}</div>
          </div>
          <div>
            <div className="eyebrow">Evidence</div>
            <div className="v">{evidence.length} records</div>
          </div>
          <div>
            <div className="eyebrow">Confidence</div>
            <div className="v">{v ? <span className="row gap"><ConfidenceMeter value={v.confidence} /> {v.confidence}</span> : "pending"}</div>
          </div>
          <div className="wide">
            <div className="eyebrow">Latest reasoning</div>
            <div className="v muted" title={reasoning}>{reasoning ?? (done ? "-" : "thinking…")}</div>
          </div>
        </div>

        {error && <p className="error">{error}</p>}
        {job?.error && <p className="error">{job.error}</p>}

        <div className="panel-head">
          <h3>Entity graph</h3>
          <span className="faint small">grows as evidence arrives · click an entity for its records</span>
        </div>
        <EntityGraph records={evidence} labels={labels} scope={scopeKeys(v)} tone={toneOf(v?.disposition)} />
        <div style={{ marginTop: 18 }}>
          <Stepper steps={steps} live={!done} />
        </div>
      </div>

      <div className="aside">
        {v && <VerdictCard v={v} />}
        {v && <Checklist id={`job:${jobId}`} items={v.next_steps} />}
        <Terminal events={events} live={!done} height={v ? 320 : 420} />
        <Panel title="Hypotheses">
          <HypothesisBoard items={hyps ?? []} />
        </Panel>
        {resolution && (
          <Panel title="Resolution check">
            <p style={{ margin: 0 }}>
              <span className="badge">{String(resolution.status)}</span> <span className="muted">{String(resolution.reason ?? "")}</span>
            </p>
          </Panel>
        )}
      </div>
    </div>
  );
}
