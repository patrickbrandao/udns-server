import type { SyncState } from "../api/types";

/** How the simulated API behaves, chosen in the prototype controls. */
export interface Scenario {
  responses: "normal" | "slow" | "failing" | "empty";
  server: SyncState;
  /** The next save finds that somebody else changed the same records. */
  conflictNext: boolean;
  /** The next change is made, and its answer never comes. */
  loseNext: boolean;
  /** The server has something that asks for an administrator. */
  warning: boolean;
  /** The server sends query logs to stdout or syslog instead of files (409 log_unavailable). */
  queryLogUnavailable: boolean;
}

const initial: Scenario = {
  responses: "normal",
  server: "synchronized",
  conflictNext: false,
  loseNext: false,
  warning: false,
  queryLogUnavailable: false,
};

let current = initial;
const listeners = new Set<() => void>();

export const scenario = {
  get: () => current,
  set(change: Partial<Scenario>) {
    current = { ...current, ...change };
    for (const listener of listeners) listener();
  },
  reset() {
    scenario.set(initial);
  },
  subscribe(listener: () => void) {
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  },
};
