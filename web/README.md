# Web UI

A React + Vite app over the JSON API in `src/sleuthsoc/api/app.py` (contract:
`docs/api.md`). It is a viewer and a launcher: it reads cases and runs, starts
investigations, and never changes anything in a SIEM. The toolchain is
[Bun](https://bun.sh).

## Screens

A paper-style analyst workspace in one monospace face (JetBrains Mono), with a
light theme and a dark one (the moon button; the choice is kept in
`localStorage`). The top bar holds the page tabs, the model and context
status and the L1 "recommend only" badge. The left column is the case queue as
folders (needs a person, not investigated, closed as benign) with a
**Triaged** count (cases with a verdict / alerts loaded). Detail pages are a
sheet (breadcrumb, title, tags, small metric boxes, the graph and a stepper of
the investigation's queries) next to a right column with the verdict, the
analyst checklist and the rest. Routes:

| Route | What it shows |
| --- | --- |
| `#/overview` | Stat tiles (alerts, cases, escalated, true positives, closed as benign, not investigated), alerts over time by severity, the verdict mix, the "needs a person" queue, recent runs, and connector status (SIEM or alert file, context, model, telemetry DB). |
| `#/cases`, `#/cases/{alert_id}` | The case queue with filters. One case: tabs for the **entity graph**, the **evidence timeline** and the report, the query stepper, and on the right the verdict, the next-steps checklist, the alert and the snapshot manifest. If the case's run is not in this server's runs folder, the page says so instead of drawing an empty graph. |
| `#/alerts` | The alert queue sorted by severity, plus the evaluation scenarios. Pick the agent and context on/off, then **Investigate**. |
| `#/jobs/{job_id}` | Live investigation: active tool, evidence count and latest reasoning, the entity graph growing as evidence arrives, the query stepper, and on the right the investigation log, hypotheses and the resolution check (then the verdict). |
| `#/runs`, `#/runs/{run_id}` | Run history; one run with its verdict, hypotheses, graph, timeline, report, tool calls and LLM calls, and **Verify audit chain**. |

**Entity graph.** Users, hosts, processes, IPs and domains from the
evidence ledger, in columns by type. Two entities are linked when one record
names both, and thicker lines mean more records. Entities in the verdict's
scope get a tinted card and a dot: red for a true positive, blue for benign,
amber for undetermined. The colours were checked for colour-blind separation
on both themes, and the legend names them too. Hover to trace links, and click
an entity to list its records.

**Evidence timeline.** One lane per source (logons, processes, network, DNS,
context). Records cited in the verdict are larger and ringed. Click any dot
to open the raw record.

**Stepper.** The investigation's tool calls in order: violet for
organisation-context lookups, green for telemetry queries, red for failures.
Hover a step for its arguments and row count.

**Checklist.** The verdict's recommended next steps as checkboxes. Ticks are
kept in the browser only; nothing is sent back or done in the SIEM.

Confidence is shown as a three-step meter (low, medium, high), because the
verdict's confidence is a category, not a percentage.

Every record ID in a report or verdict is clickable. It opens the raw row
behind the citation (`/api/records/{id}`) in a side panel, so a reader can
check a claim against the log line it cites. Context records (`ctx:...`) show
the file and line they came from.

## Running it

Production: the API serves the built files itself.

```bash
make web        # bun install --frozen-lockfile && bun run build -> web/dist
make api        # http://127.0.0.1:8000
```

Development, with hot reload (Vite proxies `/api` to port 8000):

```bash
make api        # terminal 1
make web-dev    # terminal 2: http://localhost:5173
```

Checks: `bun run typecheck`, `bun run build` (both run in CI).

## Auth

If the API runs with `SLEUTHSOC_API_TOKEN` set, click **Set API token** in the
header. The token is stored in the browser's `localStorage` and sent as a
bearer header. Live progress uses long polling (`/api/jobs/{id}/events`),
not `EventSource`, because `EventSource` cannot send that header.

## Notes

- Markdown is rendered with `react-markdown` without raw HTML, and links are
  limited to `http(s)`, `#` and `/`. Reports quote attacker-controlled log
  text, so nothing in them is trusted as markup.
- `src/types.ts` mirrors the Pydantic models by hand. Change it with the API.
