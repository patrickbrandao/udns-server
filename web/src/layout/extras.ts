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
  /** One line in the review of what is about to be saved, which may cover the bar. */
  review?: ReactNode;
  /** Below the sign-in form. */
  signIn?: ReactNode;
  /** Whether screens whose API arrives in a later phase are shown in the menus. */
  future?: boolean;
}

export const ExtrasContext = createContext<Extras>({});

export function useExtras(): Extras {
  return use(ExtrasContext);
}
