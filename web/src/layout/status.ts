import { createContext, use } from "react";
import type { Status } from "../api/types";

export interface StatusValue {
  status: Status | undefined;
  /** The last attempt to read the state had no answer. */
  unreachable: boolean;
  refresh: () => void;
}

export const StatusContext = createContext<StatusValue>({
  status: undefined,
  unreachable: false,
  refresh: () => undefined,
});

export function useStatus(): StatusValue {
  return use(StatusContext);
}
