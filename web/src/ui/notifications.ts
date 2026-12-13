import { createContext, use } from "react";
import type { Phrase } from "./Data";

export const NotifyContext = createContext<(message: Phrase) => void>(() => undefined);

/** Tells that an action worked, in a region that screen readers announce. */
export function useNotify(): (message: Phrase) => void {
  return use(NotifyContext);
}
