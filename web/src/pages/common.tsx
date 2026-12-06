import type { ReactNode } from "react";

export function Status({ loading, error, empty, emptyText }: { loading: boolean; error: string | null; empty?: boolean; emptyText?: string }) {
  if (error) return <p className="error">{error}</p>;
  if (loading) return <div className="empty">Loading…</div>;
  if (empty) return <div className="empty">{emptyText ?? "Nothing here yet."}</div>;
  return null;
}

/** A UTC timestamp, shown in the viewer's local time with the UTC value on hover. */
export function When({ ts }: { ts: string | null | undefined }) {
  if (!ts) return <span className="faint">-</span>;
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return <span>{ts}</span>;
  return (
    <time dateTime={ts} title={ts}>
      {d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })}
    </time>
  );
}

/** Breadcrumb, big title, optional tag pills under it, actions on the right. */
export function PageHead({ crumb, title, sub, tags, children }: { crumb?: ReactNode; title: ReactNode; sub?: string; tags?: ReactNode; children?: ReactNode }) {
  return (
    <div className="page-head">
      <div style={{ minWidth: 0 }}>
        {crumb && <div className="crumb">{crumb}</div>}
        <h1>{title}</h1>
        {sub && (
          <p className="sub clamp" title={sub}>
            {sub}
          </p>
        )}
        {tags && (
          <div className="tags" style={{ marginTop: 10 }}>
            {tags}
          </div>
        )}
      </div>
      {children && <div className="row gap">{children}</div>}
    </div>
  );
}

export function Panel({ title, right, children, tight, inset }: { title?: ReactNode; right?: ReactNode; children: ReactNode; tight?: boolean; inset?: boolean }) {
  return (
    <section className={`panel${tight ? " tight" : ""}${inset ? " inset" : ""}`}>
      {(title || right) && (
        <div className="panel-head">
          {title ? <h3>{title}</h3> : <span />}
          {right}
        </div>
      )}
      {children}
    </section>
  );
}

/** A row of small labelled boxes: the sheet's at-a-glance numbers. */
export function Metrics({ items }: { items: { k: ReactNode; v: ReactNode; title?: string }[] }) {
  return (
    <div className="metrics">
      {items.map((m, i) => (
        <div className="metric" key={i} title={m.title}>
          <div className="k">{m.k}</div>
          <div className="v">{m.v}</div>
        </div>
      ))}
    </div>
  );
}
