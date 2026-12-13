import { useCallback, useEffect, useEffectEvent, useState } from "react";
import { useSession } from "../session/context";

interface Settled<T> {
  /** Which request this result answers. */
  key: string;
  data: T | undefined;
  error: unknown;
}

export interface Resource<T> {
  /** Last good data for the same key. It stays on screen while it is read again. */
  data: T | undefined;
  error: unknown;
  loading: boolean;
  reload: () => void;
  /** Replaces the data with what a change returned, without reading it again. */
  replace: (data: T) => void;
}

/**
 * Reads something from the API and reads it again when `key` changes, when `reload` is
 * called and after a new sign-in.
 */
export function useResource<T>(
  key: string,
  load: (signal: AbortSignal) => Promise<T>,
): Resource<T> {
  const { epoch } = useSession();
  const [attempt, setAttempt] = useState(0);
  const [settled, setSettled] = useState<Settled<T> & { attempt: string }>();
  const request = `${String(epoch)}/${String(attempt)}`;
  const run = useEffectEvent(load);

  useEffect(() => {
    const controller = new AbortController();
    run(controller.signal).then(
      (data) => {
        if (!controller.signal.aborted)
          setSettled({ key, data, error: undefined, attempt: request });
      },
      (error: unknown) => {
        if (controller.signal.aborted) return;
        setSettled((previous) => ({
          key,
          data: previous?.key === key ? previous.data : undefined,
          error,
          attempt: request,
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
      setSettled({ key, data, error: undefined, attempt: request });
    },
    [key, request],
  );
  return {
    data: current?.data,
    error: current?.error,
    loading: current?.attempt !== request,
    reload,
    replace,
  };
}
