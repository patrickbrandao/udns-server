import { createContext, use, useLayoutEffect, useState, useSyncExternalStore } from "react";
import { useLocation } from "react-router";

export interface UnsavedTarget {
  pathname: string;
  search: string;
}

/** Something typed that was not saved. */
export interface Unsaved {
  /** What would be lost, in words: "2 changes to example.net". */
  what: string;
  /** The page where it is typed: going to any other one loses it. */
  page: string;
  /** It is kept for a whole part of the interface: going to any page at or below it loses nothing. */
  keptBelow?: string | undefined;
  /** Extra check on the destination address when `keptBelow`/`page` alone would keep it. */
  losesOn?: ((next: UnsavedTarget) => boolean) | undefined;
  /** Runs right before proceeding with a blocked navigation that discards this item. */
  onDiscard?: ((next: UnsavedTarget) => void) | undefined;
}

export interface UnsavedRegistry {
  /** Returns what takes it out. */
  add: (item: Unsaved) => () => void;
  /** Everything that is not saved now. */
  list: () => readonly Unsaved[];
  /** Runs `listener` when that changes. Returns what stops it. */
  subscribe: (listener: () => void) => () => void;
  /** Says what would be lost and runs `discard` if the person agrees. */
  ask: (lost: string[], discard: () => void) => void;
  /**
   * The same for everything that is not saved, or at once when there is nothing. It is the window of
   * the session that asks: the question goes in front of it.
   */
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
export function isLost(
  { page, keptBelow, losesOn }: Unsaved,
  pathname: string,
  search = "",
): boolean {
  if (keptBelow === undefined) {
    if (pathname !== page) return true;
  } else if (pathname !== keptBelow && !pathname.startsWith(`${keptBelow}/`)) {
    return true;
  }
  return losesOn?.({ pathname, search }) ?? false;
}

export interface UnsavedOptions {
  losesOn?: ((next: UnsavedTarget) => boolean) | undefined;
  onDiscard?: ((next: UnsavedTarget) => void) | undefined;
}

/**
 * Protects what is on a form. While `what` is not undefined, leaving the page asks first, and
 * so does closing the tab. A form lives only in its own page; `keptBelow` is for what outlives it,
 * as the pending changes of a zone, which its sections share.
 */
export function useUnsaved(
  what: string | undefined,
  keptBelow?: string,
  options?: UnsavedOptions,
): {
  /** Runs what loses it, after asking when there is something to lose. */
  guard: (discard: () => void) => void;
  forget: () => void;
} {
  const { add, ask, forget } = useUnsavedRegistry();
  const { pathname } = useLocation();
  const losesOn = options?.losesOn;
  const onDiscard = options?.onDiscard;
  // Before anything else that the same change of the page causes, as a redirection.
  useLayoutEffect(() => {
    if (what === undefined) return;
    const remove = add({ what, page: pathname, keptBelow, losesOn, onDiscard });
    window.addEventListener("beforeunload", warnBeforeUnload);
    return () => {
      remove();
      window.removeEventListener("beforeunload", warnBeforeUnload);
    };
  }, [add, what, pathname, keptBelow, losesOn, onDiscard]);
  return {
    guard: (discard) => {
      if (what === undefined) discard();
      else ask([what], discard);
    },
    forget,
  };
}

/**
 * What was typed in the page of this address when the account stopped having access to it, in words.
 * The page gives its place to another one, which says it: nothing typed goes away in silence.
 */
export function useLost(allowed: boolean): string[] {
  const { list, subscribe } = useUnsavedRegistry();
  const { pathname } = useLocation();
  const unsaved = useSyncExternalStore(subscribe, list);
  const [was, setWas] = useState({ pathname, allowed, lost: [] as string[] });
  if (was.pathname !== pathname || was.allowed !== allowed) {
    const closed = was.pathname === pathname && !allowed;
    // What is kept for more than this page is not lost with it.
    const here = unsaved.filter((item) => item.page === pathname && item.keptBelow === undefined);
    setWas({ pathname, allowed, lost: closed ? here.map(({ what }) => what) : [] });
  }
  return was.lost;
}
