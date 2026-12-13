import { createContext, use, type ReactNode } from "react";

/**
 * Pieces that the entry point adds to the pages, which know nothing about them. Today they
 * are the ones of the simulated data.
 */
export interface Extras {
  /** At the top of every page, always on the screen. */
  bar?: ReactNode;
  /** The same on the error page, where nothing else of the interface can be used. */
  notice?: ReactNode;
  /** Below the sign-in form. */
  signIn?: ReactNode;
}

export const ExtrasContext = createContext<Extras>({});

export function useExtras(): Extras {
  return use(ExtrasContext);
}
