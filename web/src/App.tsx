import { useState } from "react";
import { api, getToken, setToken } from "./api";
import { CitationProvider } from "./components/Citations";
import { useHashPath, useLoad } from "./hooks";
import { AlertsPage } from "./pages/Alerts";
import { CaseDetailPage, CasesPage } from "./pages/Cases";
import { JobPage } from "./pages/Job";
import { RunDetailPage, RunsPage } from "./pages/Runs";

function route(path: string) {
  const [, section, id] = path.split("/");
  switch (section) {
    case "cases":
      return id ? <CaseDetailPage key={id} alertId={id} /> : <CasesPage />;
    case "alerts":
      return <AlertsPage />;
    case "jobs":
      return id ? <JobPage key={id} jobId={id} /> : <CasesPage />;
    case "runs":
      return id ? <RunDetailPage key={id} runId={id} /> : <RunsPage />;
    default:
      return <p>Not found. <a href="#/cases">Go to cases</a></p>;
  }
}

export function App() {
  const path = useHashPath();
  const health = useLoad(api.health, "health");
  const section = path.split("/")[1];
  return (
    <CitationProvider>
      <header className="top">
        <h1>SleuthSOC</h1>
        <nav>
          {[["cases", "Cases"], ["alerts", "Alerts"], ["runs", "Runs"]].map(([k, label]) => (
            <a key={k} href={`#/${k}`} className={section === k ? "active" : ""}>
              {label}
            </a>
          ))}
        </nav>
        <div className="grow" />
        {health.data && (
          <span className="muted small" title={health.data.autonomy_level}>
            {health.data.model_name} · {health.data.context ? "context loaded" : "no context"}
          </span>
        )}
        {health.error && <span className="error small">API unreachable</span>}
        <TokenBox />
      </header>
      <div className="banner small">
        Recommendations only: SleuthSOC investigates and drafts a verdict; a person decides and acts.
      </div>
      <main>{route(path)}</main>
    </CitationProvider>
  );
}

function TokenBox() {
  const [value, setValue] = useState(getToken());
  const [editing, setEditing] = useState(false);
  if (!editing)
    return (
      <button className="small" onClick={() => setEditing(true)}>
        {getToken() ? "API token set" : "Set API token"}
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
      <button type="submit">Save</button>
    </form>
  );
}
