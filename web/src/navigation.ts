/** An entry of the main navigation. */
export interface NavItem {
  /** Visible label, in English. */
  label: string;
  /** Path inside the interface. */
  to: string;
}

/** Entries of the main navigation. Each screen of specs/011 adds its entry when it is built. */
export const navItems: readonly NavItem[] = [{ label: "Overview", to: "/" }];
