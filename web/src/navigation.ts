/** An entry of the main navigation. */
export interface NavItem {
  /** Visible label, in English. */
  label: string;
  /** Path inside the interface. */
  to: string;
  /** Only administrators see it: the API refuses these routes to the others (specs/010). */
  administrator?: boolean;
}

export const navItems: readonly NavItem[] = [
  { label: "Zones", to: "/zones" },
  { label: "Record groups", to: "/record-groups" },
  { label: "Accounts", to: "/users", administrator: true },
  { label: "Servers", to: "/servers", administrator: true },
  { label: "Logs", to: "/logs", administrator: true },
];
