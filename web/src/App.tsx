import { ChevronDown, ChevronRight, FolderClosed, History, KeyRound, LayoutDashboard, Moon, ScanSearch, Siren, Sun } from "lucide-react";
import { Component, useState, type ReactNode } from "react";
import { api, getToken, setToken } from "./api";
import { CitationProvider } from "./components/Citations";
import { useHashPath, useLoad } from "./hooks";
import { AlertsPage } from "./pages/Alerts";
import { CaseDetailPage, CasesPage } from "./pages/Cases";
import { JobPage } from "./pages/Job";
import { OverviewPage } from "./pages/Overview";
import { RunDetailPage, RunsPage } from "./pages/Runs";
import type { CaseSummary } from "./types";

const NAV = [
  { key: "overview", label: "Overview", icon: LayoutDashboard },
  { key: "cases", label: "Cases", icon: FolderClosed },
  { key: "alerts", label: "Alerts", icon: Siren },
  { key: "runs", label: "Runs", icon: History },
];

function route(path: string) {
  const [, section, id] = path.split("/");
  switch (section) {
    case "overview":
      return <OverviewPage />;
    case "cases":
      return id ? <CaseDetailPage key={id} alertId={id} /> : <CasesPage />;
    case "alerts":
      return <AlertsPage />;
    case "jobs":
      return id ? <JobPage key={id} jobId={id} /> : <OverviewPage />;
    case "runs":
      return id ? <RunDetailPage key={id} runId={id} /> : <RunsPage />;
    default:
      return (
        <div className="sheet empty">
          Page not found. <a href="#/overview">Go to the overview</a>
        </div>
      );
  }
}

export function App() {
  const path = useHashPath();
  const health = useLoad(api.health, "health");
  const [, section, id] = path.split("/");
  const active = section === "jobs" ? "alerts" : section;
  return (
    <CitationProvider>
      <header className="topbar">
        <a className="brand" href="#/overview" aria-label="SleuthSOC home">
          <ScanSearch size={20} className="mark" />
          <span>
            Sleuth<em>SOC</em>
          </span>
        </a>
        <nav className="nav" aria-label="Main">
          {NAV.map(({ key, label, icon: Icon }) => (
            <a key={key} href={`#/${key}`} className={active === key ? "active" : ""}>
              <Icon size={15} />
              {label}
            </a>
          ))}
        </nav>
        <span className="grow" />
        <span className="chip" title={health.data?.autonomy_level ?? "Level 1: the agent recommends, a person decides"}>
          L1 · recommend only
        </span>
        {health.data && (
          <span className="chip ok" title={health.data.fallback_models.length ? `Fallbacks: ${health.data.fallback_models.join(", ")}` : undefined}>
            <span className="dot" /> {health.data.model_name}
          </span>
        )}
        {health.data && (
          <span className={`chip${health.data.context ? " ok" : " warn"}`}>
            <span className="dot" /> {health.data.context ? "Context loaded" : "No context"}
          </span>
        )}
        {health.error && <span className="chip bad">API unreachable</span>}
        <TokenBox />
        <ThemeToggle />
      </header>
      <div className="layout">
        <CaseTree current={section === "cases" ? id : undefined} />
        <main>
          <ErrorBoundary key={path}>{route(path)}</ErrorBoundary>
        </main>
      </div>
    </CitationProvider>
  );
}

const GROUPS: { key: string; label: string; tile: string; match: (c: CaseSummary) => boolean }[] = [
  { key: "esc", label: "Needs a person", tile: "var(--rose)", match: (c) => c.escalate && c.status !== "not_investigated" },
  { key: "ni", label: "Not investigated", tile: "var(--orange)", match: (c) => c.status === "not_investigated" },
  { key: "closed", label: "Closed as benign", tile: "var(--blue)", match: (c) => !c.escalate && c.status !== "not_investigated" },
];

/** The case queue as a folder tree, with triage progress (cases with a verdict / alerts loaded). */
function CaseTree({ current }: { current?: string }) {
  const cases = useLoad(api.cases, "cases");
  const alerts = useLoad(api.alerts, "alerts");
  const [closed, setClosed] = useState<Record<string, boolean>>({});
  const cs = cases.data ?? [];
  const total = Math.max(cs.length, alerts.data?.length ?? 0);
  const pct = total ? Math.round((cs.length / total) * 100) : 0;
  return (
    <aside className="sidebar" aria-label="Case queue">
      <div className="panel tree">
        <div className="tree-head">
          <FolderClosed size={16} /> Case queue <span className="n">{cs.length}</span>
        </div>
        {cases.error && <p className="error small">{cases.error}</p>}
        {GROUPS.map((g) => {
          const items = cs.filter(g.match);
          const open = !closed[g.key];
          return (
            <div key={g.key}>
              <button className="folder" onClick={() => setClosed({ ...closed, [g.key]: open })} aria-expanded={open}>
                {open ? <ChevronDown size={14} className="chev" /> : <ChevronRight size={14} className="chev" />}
                <span className="swatch" style={{ background: g.tile, width: 14, height: 12, borderRadius: 3 }} />
                {g.label}
                <span className="n">{items.length}</span>
              </button>
              {open && items.length > 0 && (
                <div className="leafs">
                  {items.slice(0, 40).map((c) => (
                    <a
                      key={c.alert_id}
                      href={`#/cases/${encodeURIComponent(c.alert_id)}`}
                      className={`leaf${current === c.alert_id ? " active" : ""}`}
                      title={`${c.rule_title ?? c.alert_id} · ${c.host_id ?? "?"}`}
                    >
                      <span>{c.rule_title ?? c.alert_id}</span>
                    </a>
                  ))}
                </div>
              )}
            </div>
          );
        })}
        {!cases.loading && !cs.length && <div className="faint small" style={{ padding: "6px 8px" }}>No cases yet. Start one from Alerts.</div>}
      </div>
      <a className="progress-card" href="#/alerts" title="Alerts with a verdict, out of all alerts loaded">
        <div style={{ flex: 1 }}>
          <div className="row between" style={{ marginBottom: 8 }}>
            <b>TRIAGED</b>
            <span className="n">
              {cs.length} / {total}
            </span>
          </div>
          <div className="bar">
            <i style={{ width: `${pct}%` }} />
          </div>
        </div>
      </a>
    </aside>
  );
}

function ThemeToggle() {
  const [dark, setDark] = useState(() => document.documentElement.dataset.theme === "dark");
  return (
    <button
      className="icon"
      aria-label={dark ? "Use light theme" : "Use dark theme"}
      title={dark ? "Light theme" : "Dark theme"}
      onClick={() => {
        const next = dark ? "light" : "dark";
        document.documentElement.dataset.theme = next;
        try {
          localStorage.setItem("sleuthsoc.theme", next);
        } catch {
          /* private mode: theme just isn't remembered */
        }
        setDark(!dark);
      }}
    >
      {dark ? <Sun size={15} /> : <Moon size={15} />}
    </button>
  );
}

function TokenBox() {
  const [value, setValue] = useState(getToken());
  const [editing, setEditing] = useState(false);
  if (!editing)
    return (
      <button className="ghost" onClick={() => setEditing(true)}>
        <KeyRound size={14} /> {getToken() ? "Token set" : "API token"}
      </button>
    );
  return (
    <form
      className="row gap"
      onSubmit={(e) => {
        e.preventDefault();
        setToken(value.trim());
        setEditing(false);
        window.location.reload();
      }}
    >
      <input type="password" placeholder="SLEUTHSOC_API_TOKEN" value={value} onChange={(e) => setValue(e.target.value)} autoFocus />
      <button type="submit" className="primary">
        Save
      </button>
    </form>
  );
}

/** Shows a message instead of a blank page if one view fails to render (for example an old run file). */
class ErrorBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };
  static getDerivedStateFromError(error: Error) {
    return { error };
  }
  render() {
    if (this.state.error)
      return (
        <div className="sheet">
          <div className="eyebrow">This view could not be shown</div>
          <p className="error">{this.state.error.message}</p>
          <p className="muted small">The saved data may come from an older SleuthSOC version. Other pages still work.</p>
        </div>
      );
    return this.props.children;
  }
}
