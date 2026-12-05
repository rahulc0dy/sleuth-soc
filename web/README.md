# Web UI (planned)

The web UI will be a React + Vite app talking to the JSON API in
`src/sleuthsoc/api/app.py` (contract: `docs/api.md`). The backend pieces it
needs are already in place and tested:

- background investigations with live progress (server-sent events)
- run history with reports, hypotheses, tool calls and LLM call logs
- a raw-record lookup so every citation in a report can be opened

## Planned screens

1. **Alert queue**: alerts from `/api/alerts`, sortable by severity and time, with a "Investigate" button.
2. **Live investigation**: the event stream from `/api/jobs/{id}/stream`:
   tool calls as they run, the hypothesis board updating, the resolution check,
   and the stop reason.
3. **Report**: the verified report with each cited record ID clickable,
   opening `/api/records/{id}` in a side panel showing the raw log row.
4. **Run history**: `/api/runs`, filterable by scenario, agent, model and stop reason.
5. **Evaluation view** (later): metrics per scenario and agent from the eval runner.

## Development setup (when the frontend is added)

```bash
make api                                   # backend on :8000
cd web && npm create vite@latest . -- --template react-ts
npm install && npm run dev                 # frontend on :5173 (allowed by default CORS)
```

Generate TypeScript types from the Pydantic models (`JobInfo`, `AgentEvent`,
`Alert`, `InvestigationState`) rather than writing them by hand, so the UI and
backend cannot drift apart.
