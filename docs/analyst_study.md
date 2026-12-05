# Real-world validation: shadow mode and an analyst study

Offline metrics show whether SleuthSOC gets labelled alerts right. They do not
show whether it helps a person triage. This document covers two ways to find
out. Both need people and data that this repository cannot supply. The
tooling is here; the results are not.

## 1. Shadow mode

SleuthSOC triages a live alert stream **without anyone seeing its output**.
Analysts work as usual. Afterwards, their close reasons are compared with
SleuthSOC's verdicts.

### Setup

1. Connect the SIEM read-only ([siem.md](siem.md)) and run the poller:
   `sleuthsoc-poll --siem --interval 60`. Cases go to `cases/`. Do not send
   them to TheHive or the analysts' queue, because the point is that analysts
   do not see them.
2. Use a model that can see the data under your data-handling rules: a local
   model or a paid endpoint with no retention. **Not** a free hosted model.
3. Run for at least two weeks, or until at least 200 alerts, to include
   several malicious ones.

### Collecting the analysts' answers

```bash
sleuthsoc-shadow template --cases cases --out closes.csv
```

This writes one row per alert SleuthSOC has a verdict for. Fill in, from the
ticketing system or with the analysts:

| Column | Value |
| --- | --- |
| `disposition` | `true_positive`, `benign_true_positive`, `false_positive` or `undetermined` |
| `closed_utc`, `analyst`, `minutes_spent` | Optional |

Match on the SIEM's own alert ID if you prefer: `external_id` is accepted in
place of `alert_id`.

### Report

```bash
sleuthsoc-shadow agreement --cases cases --analyst closes.csv --out shadow_report.md
```

The report gives agreement and Cohen's kappa (3-way and malicious vs not),
**how many alerts analysts called a true positive that SleuthSOC would have
closed without escalating**, and a table of every disagreement. The 3-way
confusion matrix is in `shadow_report.json`, written next to it. Read each missed true positive by
hand. They are the
cases that matter most. Analyst closes are not ground truth: when the two
disagree, investigate before deciding who was right.

## 2. Analyst study (crossover)

A small within-subjects study: does a SleuthSOC report make triage faster
without making it less accurate?

### Design

- **Alerts:** 16-30 alerts from a labelled lab or public dataset, with a mix
  of malicious, benign and false positive. They are split into two blocks, A
  and B, each with the same mix of labels.
- **Conditions:** each participant triages one block *with* SleuthSOC's
  reports and the other *without*.
- **Order:** four sequences (A-with then B-without, A-without then B-with,
  B-with then A-without, B-without then A-with), assigned in rotation. Every
  block appears in both conditions, and in both positions, so block
  difficulty, learning and fatigue do not favour one condition.
- **Participants:** 3-5 people who triage alerts for a living, or advanced
  students. With so few, report each person's results and every error. Do not
  claim statistical significance.

### Running it

```bash
# reports first: triage every study alert so cases/<alert_id>/report.md exists
sleuthsoc-triage --alerts data/lab/<campaign>/build/alerts.jsonl \
    --db data/lab/<campaign>/build/telemetry.db --since 2000-01-01T00:00:00Z

sleuthsoc-shadow study-plan --dataset data/lab/<campaign>/build --cases cases \
    --participants P1,P2,P3,P4 --max-alerts 20 --out study/
```

Each `study/<participant>/` folder has a `README.md` listing the alerts in
order, `reports/` containing reports only for that person's "with" block, and
`responses.csv`. **Labels are never written into the packets.** Keep
`study/plan.json` away from participants: it shows which block is which.

Participants record start and end time, disposition, confidence (1-5) and,
in the "with" block, trust in the report (1-5) for each alert. Then:

```bash
sleuthsoc-shadow study-analyse --dataset data/lab/<campaign>/build study/*/responses.csv
```

This gives, per condition, the median minutes, accuracy, missed malicious
alerts and median trust, plus each participant's own time difference.

### What to watch for

- **Over-trust.** A wrong report that participants follow is the main risk.
  Include at least one alert where SleuthSOC's verdict is wrong, and check
  whether people caught it.
- **Time alone is not success.** Faster but less accurate is a worse result.
- **Tool access.** Participants in both conditions should have the same
  access to the raw logs (the SIEM, or the dataset's telemetry).

## Consent and data handling

- Tell participants what is being measured (their time and accuracy, not
  their competence), that taking part is voluntary, and that they can stop at
  any time. Get written consent.
- Refer to participants only by codes (P1, P2, ...). Keep the code-to-name
  mapping separately, or do not keep it at all.
- If the study is part of a university course or project, check whether your
  institution's ethics review applies before recruiting anyone.
- For shadow mode on a production SIEM, get written approval from the system
  owner. State which data the model sees, where it runs, and how long cases are
  kept. Keep `cases/` on the same footing as the SIEM data itself.
- `study/`, `cases/` and `eval/results/` are git-ignored. Do not commit
  participant responses or real alerts.
