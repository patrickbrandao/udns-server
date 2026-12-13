import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { api } from "../api/client";
import type { Status } from "../api/types";
import { useSession } from "../session/context";
import { StatusContext } from "./status";

const interval = 15_000;

/** Reads the state of the server from time to time while the page is visible. */
export function StatusProvider({ children }: { children: ReactNode }) {
  const { epoch } = useSession();
  const [status, setStatus] = useState<Status>();
  const [unreachable, setUnreachable] = useState(false);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    const read = () => {
      api.status(controller.signal).then(
        (next) => {
          if (controller.signal.aborted) return;
          setStatus(next);
          setUnreachable(false);
        },
        () => {
          if (!controller.signal.aborted) setUnreachable(true);
        },
      );
    };
    read();
    const timer = setInterval(() => {
      if (document.visibilityState === "visible") read();
    }, interval);
    return () => {
      clearInterval(timer);
      controller.abort();
    };
  }, [epoch, attempt]);

  const refresh = useCallback(() => {
    setAttempt((n) => n + 1);
  }, []);
  const value = useMemo(() => ({ status, unreachable, refresh }), [status, unreachable, refresh]);
  return <StatusContext value={value}>{children}</StatusContext>;
}
