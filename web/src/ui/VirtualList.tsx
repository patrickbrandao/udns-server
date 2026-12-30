import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";

/** Lists with at most this many items render directly without windowing. */
export const VIRTUAL_THRESHOLD = 60;

interface VirtualRowsProps<T> {
  items: readonly T[];
  /** Enable window virtualization (used in All mode when lists grow beyond VIRTUAL_THRESHOLD). */
  enabled: boolean;
  /** Number of columns in the host table so spacer rows span the full width. */
  colSpan: number;
  /** Estimated height of one row on wide screens, in pixels. */
  rowHeight?: number;
  /** Extra rows rendered above and below the viewport to keep fast scrolling smooth. */
  overscan?: number;
  /** Optional index (e.g. a deep-linked highlighted row) kept rendered so it can be scrolled into view. */
  pinnedIndex?: number | undefined;
  renderRow: (item: T, index: number) => ReactNode;
}

function effectiveRowHeight(desktopHeight: number): number {
  if (typeof window === "undefined") return desktopHeight;
  return window.innerWidth < 768 ? Math.max(desktopHeight * 2.5, 112) : desktopHeight;
}

function documentTop(element: HTMLElement | null): number {
  let top = 0;
  let current: HTMLElement | null = element;
  while (current !== null) {
    top += current.offsetTop;
    current = current.offsetParent instanceof HTMLElement ? current.offsetParent : null;
  }
  return top;
}

function windowBounds(
  desktopHeight: number,
  overscan: number,
  anchorTop: number,
): { start: number; end: number; height: number } {
  const height = effectiveRowHeight(desktopHeight);
  const viewportHeight = typeof window === "undefined" ? 800 : Math.max(window.innerHeight, 320);
  const scrollY = typeof window === "undefined" ? 0 : window.scrollY;
  const relScroll = Math.max(0, scrollY - anchorTop);
  const visibleStart = Math.floor(relScroll / height);
  const visibleCount = Math.ceil(viewportHeight / height);
  return {
    start: Math.max(0, visibleStart - overscan),
    end: visibleStart + visibleCount + overscan,
    height,
  };
}

/**
 * Lightweight zero-dependency window-synchronized virtualizer for table bodies (specs/024).
 *
 * Uses CSSOM heights on presentation spacer rows (CSP-safe with strict `style-src 'self' 'nonce-...'`)
 * so large `per_page=all` lists (500–10,000 items) keep DOM size bounded and scroll at 60 fps
 * without creating nested scroll traps on desktop or 360px mobile cards.
 */
export function VirtualRows<T>({
  items,
  enabled,
  colSpan,
  rowHeight = 44,
  overscan = 15,
  pinnedIndex,
  renderRow,
}: VirtualRowsProps<T>) {
  const active = enabled && items.length > VIRTUAL_THRESHOLD;
  const anchorRef = useRef<HTMLTableRowElement | null>(null);
  const topSpacerRef = useRef<HTMLTableCellElement | null>(null);
  const bottomSpacerRef = useRef<HTMLTableCellElement | null>(null);

  const measure = useCallback(() => {
    const anchorTop = documentTop(anchorRef.current);
    return windowBounds(rowHeight, overscan, anchorTop);
  }, [overscan, rowHeight]);

  const [range, setRange] = useState(() => windowBounds(rowHeight, overscan, 0));

  useEffect(() => {
    if (!active) return;
    const onViewportChange = () => {
      const next = measure();
      setRange((prev) =>
        prev.start === next.start && prev.end === next.end && prev.height === next.height
          ? prev
          : next,
      );
    };
    const frame = requestAnimationFrame(onViewportChange);
    window.addEventListener("scroll", onViewportChange, { passive: true });
    window.addEventListener("resize", onViewportChange, { passive: true });
    return () => {
      cancelAnimationFrame(frame);
      window.removeEventListener("scroll", onViewportChange);
      window.removeEventListener("resize", onViewportChange);
    };
  }, [active, measure]);

  let start = active ? Math.min(range.start, items.length) : 0;
  let end = active ? Math.min(Math.max(range.end, start), items.length) : items.length;
  if (active && pinnedIndex !== undefined && pinnedIndex >= 0 && pinnedIndex < items.length) {
    if (pinnedIndex < start) start = Math.max(0, pinnedIndex - 2);
    if (pinnedIndex >= end) end = Math.min(items.length, pinnedIndex + 3);
  }
  const topHeight = active ? start * range.height : 0;
  const bottomHeight = active ? Math.max(0, items.length - end) * range.height : 0;

  useEffect(() => {
    if (topSpacerRef.current !== null) {
      topSpacerRef.current.style.height = `${String(topHeight)}px`;
    }
    if (bottomSpacerRef.current !== null) {
      bottomSpacerRef.current.style.height = `${String(bottomHeight)}px`;
    }
  }, [topHeight, bottomHeight]);

  if (!active) {
    return <>{items.map((item, idx) => renderRow(item, idx))}</>;
  }

  return (
    <>
      <tr ref={anchorRef} role="presentation" aria-hidden="true" className="virtual-spacer">
        <td ref={topSpacerRef} role="presentation" colSpan={colSpan} />
      </tr>
      {items.slice(start, end).map((item, offset) => renderRow(item, start + offset))}
      {bottomHeight > 0 && (
        <tr role="presentation" aria-hidden="true" className="virtual-spacer">
          <td ref={bottomSpacerRef} role="presentation" colSpan={colSpan} />
        </tr>
      )}
    </>
  );
}
