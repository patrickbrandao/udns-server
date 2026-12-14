import { useCallback, useEffect, useEffectEvent, useRef, useState } from "react";
import { useSession } from "../session/context";
import { moment } from "./moment";

interface Settled<T> {
  /** Which request this result answers. */
  key: string;
  data: T | undefined;
  error: unknown;
  /** The moment in which the reading of the data began. */
  at: number;
}

export interface Resource<T> {
  /** Last good data for the same key. It stays on screen while it is read again. */
  data: T | undefined;
  error: unknown;
  loading: boolean;
  reload: () => void;
  /**
   * Replaces the data with what a change returned, without reading it again. It is newer than what a
   * reading in progress may bring, which is given up.
   */
  replace: (data: T) => void;
  /**
   * Gives up the reading in progress and keeps the data, when nobody says what became of a change:
   * what it brings may be from before the change, and would pass for the answer.
   */
  drop: () => void;
  /** The moment in which the reading of the data began: 0 without data. See `moment`. */
  at: number;
}

/**
 * Reads something from the API and reads it again when `key` changes, when `reload` is
 * called and after a new sign-in. Another `turn` also reads it again, with the same data on screen.
 */
export function useResource<T>(
  key: string,
  load: (signal: AbortSignal) => Promise<T>,
  turn = 0,
): Resource<T> {
  const { epoch } = useSession();
  const [attempt, setAttempt] = useState(0);
  const [settled, setSettled] = useState<Settled<T> & { request: string }>();
  const request = `${String(epoch)}/${String(attempt)}/${String(turn)}`;
  const run = useEffectEvent(load);
  /** What was asked last. */
  const asked = useRef<{ key: string; request: string; controller: AbortController }>(undefined);

  useEffect(() => {
    const controller = new AbortController();
    const at = moment();
    asked.current = { key, request, controller };
    run(controller.signal).then(
      (data) => {
        if (!controller.signal.aborted) setSettled({ key, data, error: undefined, at, request });
      },
      (error: unknown) => {
        if (controller.signal.aborted) return;
        setSettled((previous) => ({
          ...(previous?.key === key ? previous : { key, data: undefined, at: 0 }),
          error,
          request,
        }));
      },
    );
    return () => {
      controller.abort();
    };
  }, [key, request]);

  const current = settled?.key === key ? settled : undefined;
  const reload = useCallback(() => {
    setAttempt((n) => n + 1);
  }, []);
  const replace = useCallback(
    (data: T) => {
      const now = asked.current;
      // The page went on to something else while the change was being made.
      if (now?.key !== key) return;
      now.controller.abort();
      setSettled({ key, data, error: undefined, at: moment(), request: now.request });
    },
    [key],
  );
  const drop = useCallback(() => {
    const now = asked.current;
    now?.controller.abort();
    setSettled((previous) =>
      previous?.key === now?.key && previous && now
        ? { ...previous, request: now.request }
        : previous,
    );
  }, []);
  return {
    data: current?.data,
    error: current?.error,
    loading: current?.request !== request,
    reload,
    replace,
    drop,
    at: current?.at ?? 0,
  };
}
