import { useCallback, useState, type ReactNode, type MouseEvent } from "react";

/** A cursor-following tooltip: `show(e, content)` on hover, `hide()` on leave. */
export function useTooltip() {
  const [tip, setTip] = useState<{ x: number; y: number; content: ReactNode } | null>(null);
  const show = useCallback((e: MouseEvent, content: ReactNode) => {
    const x = Math.min(e.clientX + 14, window.innerWidth - 340);
    setTip({ x, y: e.clientY + 14, content });
  }, []);
  const hide = useCallback(() => setTip(null), []);
  const node = tip ? (
    <div className="tooltip" style={{ left: tip.x, top: tip.y }} role="tooltip">
      {tip.content}
    </div>
  ) : null;
  return { node, show, hide };
}
