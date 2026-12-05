# Lab note: 2026-12-05 (reproducible data foundation)

Branch: `feature/reproducible-data-foundation`. Covers phases A-C of the plan review, plus the API groundwork for the web UI.

- **Reset.** Pinned `google/gemma-4-31b-it:free`, with `nvidia/nemotron-3-ultra-550b-a55b:free` as fallback. The router alias `openrouter/free` is now rejected because one earlier run hit two different models. Added the `escalate` stop reason, a code-side resolution check, and a final conclude turn after the tool budget runs out. The earlier dev run had ended `budget_exhausted` with H1 already supported.
- **Data.** Added the `QueryBackend` interface (SQLite and in-memory), loaders for XML, Splunk exports, zips and Security 4688, an ingest report, ID collision handling, OCSF-aligned export, and campaign-grouped splits with provenance.
- **Lab.** Added a Sigma subset engine and starter rules, alert generation, emulation run log labelling (marker process tree), kappa, a datasheet template, `make lab-data`, and untested PowerShell lab scripts.
- **UI groundwork.** Agent event hooks, `InvestigationService`, and a Starlette API with server-sent events. The React frontend is planned.
- **Not yet measured:** any real-model run on the new code; the lab scripts in a real lab; full public datasets.
- **Next:** run 3 real-model trials on `dev_benign_admin` and check the stop reasons. Download one OTRF dataset, run `make data` and `make alerts`, and read the ingest report.
