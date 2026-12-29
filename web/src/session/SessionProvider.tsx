import {
  useCallback,
  useEffect,
  useEffectEvent,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { api, ApiError, setExpectedAccount, setSessionListener } from "../api/client";
import type { Account } from "../api/types";
import { raw } from "../untrusted";
import { SessionContext, type SessionValue } from "./context";

/**
 * Where a page tells the others of this browser who signed in: the session is the same for all of
 * them. Nothing that goes through it is kept.
 */
const channelName = "udns-session";

/** Reads who is signed in and notices when the session ends. */
export function SessionProvider({ children }: { children: ReactNode }) {
  const [account, setCurrent] = useState<Account | null>();
  const [error, setError] = useState<unknown>();
  const [epoch, setEpoch] = useState(0);
  const [attempt, setAttempt] = useState(0);
  const [expired, setExpired] = useState(false);
  const [refusals, setRefusals] = useState(0);
  const [reauthenticatedUntil, setReauthenticatedUntil] = useState<number | null>(null);
  const reauthRef = useRef<number | null>(null);
  /** Changes when somebody signs in or out here: an answer from before is about another session. */
  const turn = useRef(0);
  /** Account announced by another tab while this one was still reading who is signed in. */
  const other = useRef<unknown>(undefined);
  const channel = useRef<BroadcastChannel>(undefined);

  /**
   * The session of this browser is of this account now. When it is not the one of this page, what is
   * typed here would be sent as of somebody else: the page asks for its own account again.
   */
  const inUse = useEffectEvent((username: unknown) => {
    if (account === undefined) other.current = username;
    else if (account && username !== raw(account.username)) {
      reauthRef.current = null;
      setReauthenticatedUntil(null);
      setExpired(true);
    }
  });

  useEffect(() => {
    const opened = new BroadcastChannel(channelName);
    opened.onmessage = ({ data }: MessageEvent<unknown>) => {
      inUse(data);
    };
    channel.current = opened;
    return () => {
      opened.close();
      channel.current = undefined;
    };
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    const during = turn.current;
    other.current = undefined;
    api.me(controller.signal).then(
      (me) => {
        if (controller.signal.aborted || during !== turn.current) return;
        setExpectedAccount(raw(me.username));
        setCurrent(me);
        if (other.current !== undefined && other.current !== raw(me.username)) setExpired(true);
        other.current = undefined;
      },
      (problem: unknown) => {
        if (controller.signal.aborted || during !== turn.current) return;
        other.current = undefined;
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
        reauthRef.current = null;
        setReauthenticatedUntil(null);
        setExpired(true);
      },
      // Somebody changed the role of the account: the pages stop offering what it lost.
      forbidden: () => {
        setRefusals((n) => n + 1);
        const during = turn.current;
        api.me(controller.signal).then(
          (me) => {
            if (controller.signal.aborted || during !== turn.current) return;
            // Never the account of another tab in the place of the one of this page.
            setCurrent((now) => (now && raw(now.username) === raw(me.username) ? me : now));
            inUse(raw(me.username));
          },
          () => undefined,
        );
      },
    });
    return () => {
      controller.abort();
      setSessionListener(undefined);
      setExpectedAccount(undefined);
    };
  }, []);

  const setAccount = useCallback((next: Account | null) => {
    turn.current += 1;
    other.current = undefined;
    setExpectedAccount(next === null ? undefined : raw(next.username));
    if (next !== null) channel.current?.postMessage(raw(next.username));
    setCurrent(next);
    setError(undefined);
    setExpired(false);
    reauthRef.current = null;
    setReauthenticatedUntil(null);
    setEpoch((n) => n + 1);
  }, []);
  const markReauthenticated = useCallback((untilIso: string) => {
    const parsed = Date.parse(untilIso);
    const next = Number.isNaN(parsed) ? null : parsed;
    reauthRef.current = next;
    setReauthenticatedUntil(next);
  }, []);
  const clearReauthenticated = useCallback(() => {
    reauthRef.current = null;
    setReauthenticatedUntil(null);
  }, []);
  const isRecentlyReauthenticated = useCallback((): boolean => {
    const until = reauthRef.current;
    // Leave a small 5-second safety margin against network latency and clock drift.
    return until !== null && Date.now() < until - 5_000;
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
      refusals,
      reauthenticatedUntil,
      isRecentlyReauthenticated,
      markReauthenticated,
      clearReauthenticated,
      setAccount,
      update,
      refresh,
      retry,
    }),
    [
      account,
      error,
      epoch,
      expired,
      refusals,
      reauthenticatedUntil,
      isRecentlyReauthenticated,
      markReauthenticated,
      clearReauthenticated,
      setAccount,
      update,
      refresh,
      retry,
    ],
  );
  return <SessionContext value={value}>{children}</SessionContext>;
}
