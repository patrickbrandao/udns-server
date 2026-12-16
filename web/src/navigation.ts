/** An entry of the main navigation. */
export interface NavItem {
  /** Visible label, in English. */
  label: string;
  /** Path inside the interface. */
  to: string;
  /** Only administrators see it: the API refuses these routes to the others (specs/010). */
  administrator?: boolean;
  /** API arrives in a later phase (F3 or F4): hidden from the menu until then. */
  future?: boolean;
}

export const navItems: readonly NavItem[] = [
  { label: "Zones", to: "/zones" },
  { label: "Accounts", to: "/users", administrator: true },
  { label: "Servers", to: "/servers", administrator: true, future: true },
  { label: "Logs", to: "/logs", administrator: true, future: true },
];
