import ReactMarkdown from "react-markdown";
import { RecordId } from "./Citations";

// Record IDs in reports are written as inline code. Anything shaped like an ID
// becomes clickable: it must contain a digit or a colon (a-101, ctx:asset:W05)
// and not be a timestamp, a table name or a run ID, which reports also put in
// code spans. Raw HTML in the markdown is never rendered.
const ID_SHAPE = /^[A-Za-z0-9][\w:.\-/]{0,159}$/;
const NOT_ID = /^\d{4}-\d{2}-\d{2}(T|$)|^context_\w+$|^\w+_events$|__/;

function isRecordId(value: string): boolean {
  return ID_SHAPE.test(value) && /[\d:]/.test(value) && !NOT_ID.test(value);
}

export function Markdown({ text }: { text: string }) {
  return (
    <div className="md">
      <ReactMarkdown
        skipHtml
        components={{
          code({ className, children }) {
            const value = String(children ?? "");
            const block = Boolean(className) || value.includes("\n");
            if (!block && isRecordId(value)) return <RecordId id={value} />;
            return <code className={className}>{children}</code>;
          },
          a({ href, children }) {
            const safe = href && /^(https?:|#|\/)/.test(href) ? href : undefined;
            return (
              <a href={safe} rel="noreferrer noopener" target={safe?.startsWith("http") ? "_blank" : undefined}>
                {children}
              </a>
            );
          },
        }}
      >
        {text}
      </ReactMarkdown>
    </div>
  );
}
