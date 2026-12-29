import { createContext, use } from "react";
import type { Account } from "../api/types";

export interface SessionValue {
  /** The account in use, null when nobody is signed in, undefined while it is being read. */
  account: Account | null | undefined;
  /** Why the account could not be read. */
  error: unknown;
  /** Changes at each sign-in, so that what is on screen is read again. */
  epoch: number;
  /** The session ended while a screen was open, or another account took its place in the browser. */
  expired: boolean;
  /**
   * Changes each time that the server refuses something to the account. Its role may not be the one
   * that is known here: what a page knows of it is read again.
   */
  refusals: number;
  /**
   * In-memory expiration epoch (ms) of the recent password confirmation window for sensitive key
   * operations (`POST /session/reauthenticate`, specs/020). Never stored in browser storage.
   */
  reauthenticatedUntil: number | null;
  /** Whether the session currently holds a valid recent password confirmation window. */
  isRecentlyReauthenticated: () => boolean;
  /** Records the expiration instant returned by `POST /session/reauthenticate` in memory only. */
  markReauthenticated: (untilIso: string) => void;
  /** Clears the in-memory reauthentication timestamp (e.g. after `403 reauth_required`). */
  clearReauthenticated: () => void;
  /** Somebody signed in, or out. */
  setAccount: (account: Account | null) => void;
  /** The account in use changed, in the same session. */
  update: (account: Account) => void;
  /** Reads everything on screen again. */
  refresh: () => void;
  /** Tries to read the account again, after an error. */
  retry: () => void;
}

export const SessionContext = createContext<SessionValue | null>(null);

export function useSession(): SessionValue {
  const value = use(SessionContext);
  if (value === null) throw new Error("useSession needs a SessionProvider");
  return value;
}

/** The signed-in account. Only for screens inside the layout, which requires one. */
export function useAccount(): Account {
  const { account } = useSession();
  if (!account) throw new Error("useAccount needs a signed-in account");
  return account;
}
