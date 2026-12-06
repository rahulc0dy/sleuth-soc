import { useState } from "react";

/** Recommended next steps as an analyst checklist. Ticks are kept in this browser only. */
export function Checklist({ id, items, title = "Next steps for the analyst" }: { id: string; items: string[]; title?: string }) {
  const storeKey = `sleuthsoc.checklist.${id}`;
  const [done, setDone] = useState<Record<number, boolean>>(() => {
    try {
      return JSON.parse(localStorage.getItem(storeKey) ?? "{}");
    } catch {
      return {};
    }
  });
  const toggle = (i: number) => {
    const next = { ...done, [i]: !done[i] };
    setDone(next);
    try {
      localStorage.setItem(storeKey, JSON.stringify(next));
    } catch {
      /* not remembered */
    }
  };
  const n = items.filter((_, i) => done[i]).length;
  return (
    <section className="panel">
      <div className="panel-head">
        <h3>{title}</h3>
        <span className="faint small">
          {n}/{items.length}
        </span>
      </div>
      {!items.length ? (
        <div className="faint small">The agent recommended no further steps.</div>
      ) : (
        <div className="checklist">
          {items.map((x, i) => (
            <label key={i} className={done[i] ? "done" : undefined}>
              <input type="checkbox" checked={Boolean(done[i])} onChange={() => toggle(i)} />
              <span>{x}</span>
            </label>
          ))}
        </div>
      )}
      <p className="faint small" style={{ margin: "12px 0 0" }}>
        Recommendations only. A person decides and acts.
      </p>
    </section>
  );
}
