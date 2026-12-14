/*
 * The notices at the top and the pending changes at the bottom stay on the screen while the page
 * scrolls, but only when they leave enough of it to the page. How much the two may take together
 * is the height of `.bars-limit`, in styles.css, the only place that says it. Each part is
 * followed from its `ref`, and everything else comes from the heights, whatever the width of the
 * screen, the size of the letters and the notices that there are.
 *
 * What depends on the result is never part of what is measured, or the two would chase each other:
 * the notices have their own height below, also when the screen shows only a part of them, and the
 * line with the state of the server, which appears when they scroll, is outside the bar.
 */

type Part = "limit" | "notices" | "pending" | "message" | "review";

const parts = new Map<Part, HTMLElement>();
let observer: ResizeObserver | undefined;
/** The height of the notices with nothing opened in them. */
let folded = 0;

function heightOf(element: Element | undefined): number {
  return element?.getBoundingClientRect().height ?? 0;
}

/** What somebody opened in the notices. It goes away again, so it decides nothing. */
const opened = "details[open] > :not(summary), [data-opened]";

function arrange(): void {
  const limit = heightOf(parts.get("limit"));
  const notices = parts.get("notices");
  const pending = heightOf(parts.get("pending"));
  const whole = heightOf(notices);
  const frame = notices?.parentElement;
  // A scroll bar, there only while something is open, makes the lines shorter: it does not count.
  if (frame?.clientWidth === frame?.offsetWidth) {
    const extra = [...(notices?.querySelectorAll(opened) ?? [])].map(heightOf);
    folded = extra.reduce((rest, height) => rest - height, whole);
  }
  const fixed = limit > 0 && folded + pending <= limit;
  const most = limit - pending;
  const root = document.documentElement;
  root.toggleAttribute("data-fixed-bars", fixed);
  const set = (name: string, height: number) => {
    root.style.setProperty(name, `${String(height)}px`);
  };
  set("--notices-most", most);
  set("--notices-height", fixed ? Math.min(whole, most) : 0);
  set("--pending-height", fixed ? pending : 0);
  set("--message-height", heightOf(parts.get("message")));
  set("--review-state-height", heightOf(parts.get("review")));
}

/** A `ref` that follows the height of this part while it is on the page. */
function follow(part: Part) {
  return (element: HTMLElement | null) => {
    if (element === null) return;
    observer ??= new ResizeObserver(arrange);
    parts.set(part, element);
    observer.observe(element);
    // Now, and not in the next frame: nothing is drawn in the wrong place first.
    arrange();
    return () => {
      observer?.unobserve(element);
      if (parts.get(part) === element) parts.delete(part);
      arrange();
    };
  };
}

/** Nothing to see: its height is the most that the bars may take. */
export const followLimit = follow("limit");
/** The content of the notices, inside of what scrolls. */
export const followNotices = follow("notices");
/** The bar with the pending changes. */
export const followPending = follow("pending");
/** The message in the corner, which goes above the bar. */
export const followMessage = follow("message");
/** The state of the server in the review of the changes, which scrolls below it. */
export const followReview = follow("review");

/**
 * Scrolls the notices to one of them that has just come, when it is out of their part of the
 * screen: only what somebody opened makes them longer than it. The page itself does not move.
 */
export function revealNotice(element: HTMLElement): void {
  const frame = element.closest<HTMLElement>(".notices");
  if (frame === null || frame.scrollHeight <= frame.clientHeight) return;
  const { top, bottom } = element.getBoundingClientRect();
  const start = frame.getBoundingClientRect().top + frame.clientTop;
  const below = bottom - (start + frame.clientHeight);
  const above = top - start;
  // The start of one that does not fit, and nothing when it is already there.
  if (above < 0) frame.scrollTop += above;
  else if (below > 0) frame.scrollTop += Math.min(below, above);
}
