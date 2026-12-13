import { createContext, use } from "react";
import type { Status } from "../api/types";

/** Why the last attempt to read the state of the server failed. */
export type StatusFailure =
  /** Nothing answered, or only a proxy did. */
  | "no_answer"
  /** The server answered that it could not say. */
  | "error";

export interface StatusValue {
  status: Status | undefined;
  failure: StatusFailure | undefined;
  refresh: () => void;
}

export const StatusContext = createContext<StatusValue>({
  status: undefined,
  failure: undefined,
  refresh: () => undefined,
});

export function useStatus(): StatusValue {
  return use(StatusContext);
}

/** Place of the notices about the server, among the ones fixed at the top of the page. */
export const StatusSlotContext = createContext<HTMLElement | null>(null);
