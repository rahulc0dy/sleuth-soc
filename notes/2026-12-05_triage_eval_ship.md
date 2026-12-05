# Lab note: 2026-12-05 (phases D-G: triage, evaluation v2, validation tooling, ship)

Branch: `feature/reproducible-data-foundation`, on top of the phase A-C work in
`2026-12-05_reproducible_data_foundation.md`. Not committed yet.

- **Decision: the lab and the default SIEM are Wazuh.** It is fully open
  source, its indexer is OpenSearch, and it fits the small-team, keep-it-local
  positioning. Elastic Security is a second profile on the same read-only
  `_search` client. Triage snapshots each alert's events into
  `cases/<alert_id>/` and does not query the SIEM on every tool call, so a
  case can be re-run and every citation points at a stored row.
- **D, context and triage.** Organisation context store (assets, identities,
  allowlists, runbooks, past cases, threat intel) with `ctx:` record IDs and
  an as-of-alert-time cutoff. Code-run prefetch before step 0. A verdict
  schema in which code overrides the model's disposition and confidence. The
  resolution check will not resolve on context alone. Fail-closed cases.
  Secret redaction, a hash-chained audit log, a cost per alert and a cost cap.
  Case sinks: files, signed webhook, TheHive.
- **E, evaluation v2.** Alert-level metrics with missed-malicious rate as the
  headline, a campaign-clustered bootstrap, a failure taxonomy, eight
  variants, a freeze manifest, a run-once test ledger
  (`eval/TEST_RUNS.jsonl`) and a prompt-injection corpus. The smoke
  evaluation runs in CI. A real-model workflow is started by hand.
- **F, validation tooling.** Shadow-mode agreement (kappa, missed analyst
  TPs), crossover study packets and analysis. Protocol and consent are in
  `docs/analyst_study.md`.
- **G, ship.** React UI (Bun, Vite) served by the API, Docker Compose with
  Ollama, a demo profile with a seeded OpenSearch and the poller, an MCP stdio
  server, and docs (`siem.md`, `evaluation.md`, `analyst_study.md`,
  `deploy.md`).
- **Checked:** 179 tests and ruff pass. The web UI typechecks and builds.
  Each screen was rendered in headless Firefox against the API, with a
  scripted model on the benign-admin alert: BTP, high confidence, no
  escalation, audit chain intact, `ctx:` and telemetry citations open. The
  demo seeding round trip was checked offline.
- **Not checked:** the Docker image (no Docker daemon here; CI will build
  it), a real Wazuh indexer, any real-model run on the new code, and the lab
  scripts.
- **Next:** push and watch CI, including the new Docker job. Run 3 real-model
  trials on the toy set with `eval-real-model.yml`, or locally with Ollama,
  and read the failure taxonomy. Then stand up the Wazuh lab.
