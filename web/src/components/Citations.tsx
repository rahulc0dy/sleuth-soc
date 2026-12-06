import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { api } from "../api";
import type { RecordLookup } from "../types";

const CitationContext = createContext<(id: string) => void>(() => {});

export function useOpenCitation(): (id: string) => void {
  return useContext(CitationContext);
}

/** Provides `openCitation(id)` and renders the side panel with the raw record behind a citation. */
export function CitationProvider({ children }: { children: ReactNode }) {
  const [id, setId] = useState<string | null>(null);
  return (
    <CitationContext.Provider value={setId}>
      {children}
      {id && <CitationPanel id={id} onClose={() => setId(null)} />}
    </CitationContext.Provider>
  );
}

function CitationPanel({ id, onClose }: { id: string; onClose: () => void }) {
  const [found, setFound] = useState<RecordLookup | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    setFound(null);
    setError(null);
    api.record(id).then((r) => live && setFound(r)).catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [id]);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <aside className="panel-side" aria-label={`Record ${id}`}>
      <header>
        <div>
          <div className="eyebrow">Cited record</div>
          <code style={{ fontSize: 15, fontWeight: 700 }}>{id}</code>
        </div>
        <button onClick={onClose} aria-label="Close">
          Close
        </button>
      </header>
      {error && <p className="error">{error}</p>}
      {!found && !error && <p className="muted">Loading…</p>}
      {found && (
        <>
          <p className="muted small">
            Table <code>{found.table}</code>
            {typeof found.record.provenance === "string" && <> · from {found.record.provenance}</>}
          </p>
          <table className="kv">
            <tbody>
              {Object.entries(found.record)
                .filter(([k]) => k !== "raw_payload")
                .map(([k, v]) => (
                  <tr key={k}>
                    <th>{k}</th>
                    <td>{fmt(v)}</td>
                  </tr>
                ))}
            </tbody>
          </table>
          {found.record.raw_payload != null && (
            <>
              <h4>Raw payload</h4>
              <pre>{JSON.stringify(found.record.raw_payload, null, 2)}</pre>
            </>
          )}
        </>
      )}
    </aside>
  );
}

function fmt(v: unknown): string {
  if (v === null || v === undefined) return "";
  return typeof v === "object" ? JSON.stringify(v) : String(v);
}

/** A record ID rendered as a button that opens the citation panel. */
export function RecordId({ id }: { id: string }) {
  const open = useOpenCitation();
  return (
    <button className="rid" onClick={() => open(id)} title="Open the cited record">
      {id}
    </button>
  );
}
