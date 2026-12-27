import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { api, ApiError } from "../api/client";
import type { Status } from "../api/types";
import { useSession } from "../session/context";
import { StatusContext, type StatusFailure } from "./status";

const interval = 15_000;
const pollTimeout = 10_000;

function failureOf(error: unknown): StatusFailure | undefined {
  if (!(error instanceof ApiError)) return "error";
  // The session ended: the server is there, and the dialog of the session says what to do.
  if (error.status === 401) return undefined;
  return [0, 502, 504].includes(error.status) ? "no_answer" : "error";
}

/** Reads the state of the server from time to time while the page is visible. */
export function StatusProvider({ children }: { children: ReactNode }) {
  const { epoch } = useSession();
  const [status, setStatus] = useState<Status>();
  const [failure, setFailure] = useState<StatusFailure>();
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    let inFlight = false;

    const schedule = () => {
      if (controller.signal.aborted) return;
      clearTimeout(timer);
      timer = setTimeout(() => {
        if (controller.signal.aborted) return;
        if (document.visibilityState === "visible") read();
        else schedule();
      }, interval);
    };

    const read = () => {
      if (controller.signal.aborted || inFlight) return;
      inFlight = true;
      api
        .status(controller.signal, pollTimeout)
        .then(
          (next) => {
            if (controller.signal.aborted) return;
            setStatus(next);
            setFailure(undefined);
          },
          (error: unknown) => {
            if (!controller.signal.aborted) setFailure(failureOf(error));
          },
        )
        .finally(() => {
          inFlight = false;
          schedule();
        });
    };

    read();
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [epoch, attempt]);

  const refresh = useCallback(() => {
    setAttempt((n) => n + 1);
  }, []);
  const value = useMemo(() => ({ status, failure, refresh }), [status, failure, refresh]);
  return <StatusContext value={value}>{children}</StatusContext>;
}
