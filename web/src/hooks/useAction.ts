import { useCallback, useRef, useState } from "react";
import { mayBeDone } from "../api/client";

export interface Action<A extends unknown[]> {
  run: (...args: A) => void;
  pending: boolean;
  error: unknown;
  /**
   * An attempt ended without anybody saying whether it was done, and nothing told it since then: a
   * later one that is refused does not say that the first was not done.
   */
  unsure: boolean;
  /** Forgets the error, before another attempt. */
  clear: () => void;
  /** Forgets everything: the page reads again what is on the server. */
  settle: () => void;
}

/** Runs `look` when nobody says whether a change was made, as to read again the list behind it. */
export async function unsureOf<T>(change: Promise<T>, look: () => void): Promise<T> {
  try {
    return await change;
  } catch (error) {
    if (mayBeDone(error)) look();
    throw error;
  }
}

/** A change sent to the API: keeps its progress and its error, and ignores a second press. */
export function useAction<A extends unknown[]>(perform: (...args: A) => Promise<void>): Action<A> {
  const busy = useRef(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<unknown>();
  const [unsure, setUnsure] = useState(false);
  const run = (...args: A) => {
    if (busy.current) return;
    busy.current = true;
    setPending(true);
    setError(undefined);
    perform(...args)
      .then(
        () => {
          setUnsure(false);
        },
        (problem: unknown) => {
          setError(problem);
          if (mayBeDone(problem)) setUnsure(true);
        },
      )
      .finally(() => {
        busy.current = false;
        setPending(false);
      });
  };
  const clear = useCallback(() => {
    setError(undefined);
  }, []);
  const settle = useCallback(() => {
    setError(undefined);
    setUnsure(false);
  }, []);
  return { run, pending, error, unsure, clear, settle };
}
