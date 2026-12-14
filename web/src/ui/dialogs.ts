import { useLayoutEffect, useState } from "react";

/*
 * A window makes everything else on the page unreachable. Two of them at the same time would do it
 * to each other, and leave nothing to press: so there is only one at a time, whoever opens them and
 * in whatever order. The others wait, with what was typed in them.
 */

/** What a window is about, from the one that gives its place to the one that takes it. */
const layers = [
  /** Something of the page. */
  "page",
  /** The sign-in after the end of a session: until then nothing of the page can be saved. */
  "session",
  /** A question that the window of the session asks. */
  "session question",
] as const;
export type Layer = (typeof layers)[number];

/**
 * Where a window is. One that comes while another has precedence is only put on the page when its
 * turn comes. One that was already there is hidden, and not taken off: it keeps the place of the
 * focus and of the scrolling, besides what was typed.
 */
export type Place = "waiting" | "front" | "behind";

interface Entry {
  layer: Layer;
  setFront: (front: boolean) => void;
}

/** The windows of the page, in the order in which they came. */
let entries: readonly Entry[] = [];

function arrange(next: readonly Entry[]): void {
  entries = next;
  const rank = ({ layer }: Entry) => layers.indexOf(layer);
  const front = entries.reduce<Entry | undefined>(
    (found, each) => (found === undefined || rank(each) >= rank(found) ? each : found),
    undefined,
  );
  for (const each of entries) each.setFront(each === front);
}

/** The place of a window while it is open. It is known before anything is drawn. */
export function usePlace(layer: Layer): Place {
  const [front, setFront] = useState(false);
  const [seen, setSeen] = useState(false);
  if (front && !seen) setSeen(true);
  useLayoutEffect(() => {
    const entry: Entry = { layer, setFront };
    arrange([...entries, entry]);
    return () => {
      arrange(entries.filter((each) => each !== entry));
    };
  }, [layer]);
  // Two that come at once never get here in front both: only the one that is in front in the end.
  return front ? "front" : seen ? "behind" : "waiting";
}
