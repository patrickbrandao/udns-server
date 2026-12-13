import { createContext, use, useLayoutEffect } from "react";
import { useLocation } from "react-router";

/** Something typed that was not saved. */
export interface Unsaved {
  /** What would be lost, in words: "2 changes to example.net". */
  what: string;
  /** The page where it is typed: going to any other one loses it. */
  page: string;
  /** It is kept for a whole part of the interface: going to any page at or below it loses nothing. */
  keptBelow?: string | undefined;
}

export interface UnsavedRegistry {
  /** Returns what takes it out. */
  add: (item: Unsaved) => () => void;
  /** Says what would be lost and runs `discard` if the person agrees. */
  ask: (lost: string[], discard: () => void) => void;
  /** The same for everything that is not saved, or at once when there is nothing. */
  guardAll: (discard: () => void) => void;
  /** Nothing is pending anymore: it was saved, or what it was about is gone. */
  forget: () => void;
}

export const UnsavedContext = createContext<UnsavedRegistry | null>(null);

export function useUnsavedRegistry(): UnsavedRegistry {
  const registry = use(UnsavedContext);
  if (registry === null) throw new Error("useUnsavedRegistry needs an UnsavedProvider");
  return registry;
}

function warnBeforeUnload(event: BeforeUnloadEvent) {
  event.preventDefault();
}

/** Whether going to the address loses what was typed. */
export function isLost({ page, keptBelow }: Unsaved, pathname: string): boolean {
  if (keptBelow === undefined) return pathname !== page;
  return pathname !== keptBelow && !pathname.startsWith(`${keptBelow}/`);
}

/**
 * Protects what is on a form. While `what` is not undefined, leaving the page asks first, and
 * so does closing the tab. A form lives only in its own page; `keptBelow` is for what outlives it,
 * as the pending changes of a zone, which its sections share.
 */
export function useUnsaved(
  what: string | undefined,
  keptBelow?: string,
): {
  /** Runs what loses it, after asking when there is something to lose. */
  guard: (discard: () => void) => void;
  forget: () => void;
} {
  const { add, ask, forget } = useUnsavedRegistry();
  const { pathname } = useLocation();
  // Before anything else that the same change of the page causes, as a redirection.
  useLayoutEffect(() => {
    if (what === undefined) return;
    const remove = add({ what, page: pathname, keptBelow });
    window.addEventListener("beforeunload", warnBeforeUnload);
    return () => {
      remove();
      window.removeEventListener("beforeunload", warnBeforeUnload);
    };
  }, [add, what, pathname, keptBelow]);
  return {
    guard: (discard) => {
      if (what === undefined) discard();
      else ask([what], discard);
    },
    forget,
  };
}
