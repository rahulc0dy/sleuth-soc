export function Status({ loading, error, empty, emptyText }: { loading: boolean; error: string | null; empty?: boolean; emptyText?: string }) {
  if (error) return <p className="error">{error}</p>;
  if (loading) return <p className="muted">Loading…</p>;
  if (empty) return <p className="muted">{emptyText ?? "Nothing here yet."}</p>;
  return null;
}

/** A UTC timestamp, shown in the viewer's local time with the UTC value on hover. */
export function When({ ts }: { ts: string | null | undefined }) {
  if (!ts) return <span className="muted">-</span>;
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return <span>{ts}</span>;
  return <time dateTime={ts} title={ts}>{d.toLocaleString()}</time>;
}
