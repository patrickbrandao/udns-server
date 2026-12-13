import { createContext, use } from "react";

export const NotifyContext = createContext<(message: string) => void>(() => undefined);

/** Tells that an action worked, in a region that screen readers announce. */
export function useNotify(): (message: string) => void {
  return use(NotifyContext);
}
