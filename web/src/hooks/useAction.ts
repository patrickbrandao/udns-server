import { useCallback, useRef, useState } from "react";

export interface Action<A extends unknown[]> {
  run: (...args: A) => void;
  pending: boolean;
  error: unknown;
  clear: () => void;
}

/** A change sent to the API: keeps its progress and its error, and ignores a second press. */
export function useAction<A extends unknown[]>(perform: (...args: A) => Promise<void>): Action<A> {
  const busy = useRef(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<unknown>();
  const run = (...args: A) => {
    if (busy.current) return;
    busy.current = true;
    setPending(true);
    setError(undefined);
    perform(...args)
      .catch((problem: unknown) => {
        setError(problem);
      })
      .finally(() => {
        busy.current = false;
        setPending(false);
      });
  };
  const clear = useCallback(() => {
    setError(undefined);
  }, []);
  return { run, pending, error, clear };
}
