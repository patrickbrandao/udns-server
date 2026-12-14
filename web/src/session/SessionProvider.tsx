import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { api, ApiError, setSessionListener } from "../api/client";
import type { Account } from "../api/types";
import { raw } from "../untrusted";
import { SessionContext, type SessionValue } from "./context";

/** Reads who is signed in and notices when the session ends. */
export function SessionProvider({ children }: { children: ReactNode }) {
  const [account, setCurrent] = useState<Account | null>();
  const [error, setError] = useState<unknown>();
  const [epoch, setEpoch] = useState(0);
  const [attempt, setAttempt] = useState(0);
  const [expired, setExpired] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    api.me(controller.signal).then(
      (me) => {
        if (!controller.signal.aborted) setCurrent(me);
      },
      (problem: unknown) => {
        if (controller.signal.aborted) return;
        if (problem instanceof ApiError && problem.status === 401) setCurrent(null);
        else setError(problem);
      },
    );
    return () => {
      controller.abort();
    };
  }, [attempt]);

  useEffect(() => {
    const controller = new AbortController();
    setSessionListener({
      ended: () => {
        setExpired(true);
      },
      // Somebody changed the role of the account: the pages stop offering what it lost.
      forbidden: () => {
        api.me(controller.signal).then(
          (me) => {
            if (controller.signal.aborted) return;
            // Another account may have signed in, in another tab: that is not for this page to tell.
            setCurrent((now) => (now && raw(now.username) === raw(me.username) ? me : now));
          },
          () => undefined,
        );
      },
    });
    return () => {
      controller.abort();
      setSessionListener(undefined);
    };
  }, []);

  const setAccount = useCallback((next: Account | null) => {
    setCurrent(next);
    setError(undefined);
    setExpired(false);
    setEpoch((n) => n + 1);
  }, []);
  const update = useCallback((next: Account) => {
    setCurrent(next);
  }, []);
  const refresh = useCallback(() => {
    setEpoch((n) => n + 1);
  }, []);
  const retry = useCallback(() => {
    setError(undefined);
    setAttempt((n) => n + 1);
  }, []);

  const value = useMemo<SessionValue>(
    // A session that ends before anybody signs in is not an expired one.
    () => ({
      account,
      error,
      epoch,
      expired: expired && account != null,
      setAccount,
      update,
      refresh,
      retry,
    }),
    [account, error, epoch, expired, setAccount, update, refresh, retry],
  );
  return <SessionContext value={value}>{children}</SessionContext>;
}
