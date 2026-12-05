# Web UI

A React + Vite app over the JSON API in `src/sleuthsoc/api/app.py` (contract:
`docs/api.md`). It is a viewer and a launcher: it reads cases and runs, starts
investigations, and never changes anything in a SIEM. The toolchain is
[Bun](https://bun.sh).

## Screens

| Route | What it shows |
| --- | --- |
| `#/cases` | Triaged alerts with verdict, confidence and escalation; escalated cases are marked. |
| `#/cases/{alert_id}` | Verdict card (disposition, checks the code applied, scope, gaps, next steps), the alert, the telemetry snapshot manifest and the report. |
| `#/alerts` | The alert queue sorted by severity, plus the evaluation scenarios. Pick the agent and whether to use organisation context, then **Investigate**. |
| `#/jobs/{job_id}` | Live investigation: prefetch and tool calls as they run, the hypothesis board, the resolution check, then the verdict. |
| `#/runs`, `#/runs/{run_id}` | Run history; one run's verdict, hypotheses, report, tool calls and LLM calls, and a **Verify audit chain** button. |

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
