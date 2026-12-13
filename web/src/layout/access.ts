import { useMatches } from "react-router";
import type { Account, Role } from "../api/types";

/**
 * Who a page is for, by the roles of specs/010. Every page of `routes.tsx` declares one, and
 * a page without it is shown to nobody. The API is what refuses: here the interface only
 * avoids offering what would be refused.
 */
export type Access =
  /** Also with nobody signed in. */
  | "anyone"
  /** Any account. */
  | "account"
  | "administrator"
  /** Whoever sees the zone of the address, and who has at least that role in it. */
  | "zone-viewer"
  | "zone-editor"
  | "zone-administrator";

const zoneRoles: Partial<Record<Access, readonly Role[]>> = {
  "zone-viewer": ["viewer", "editor", "administrator"],
  "zone-editor": ["editor", "administrator"],
  "zone-administrator": ["administrator"],
};

/** Whether the account may open the page, as far as it is known without reading the zone. */
export function accountMayOpen(access: Access | undefined, account: Account): boolean {
  if (access === undefined) return false;
  return access !== "administrator" || account.administrator;
}

/** Whether somebody with this role in the zone may open the page. */
export function roleMayOpen(access: Access | undefined, role: Role): boolean {
  return access !== undefined && (zoneRoles[access]?.includes(role) ?? false);
}

/** What the page of the current address declares. */
export function useAccess(): Access | undefined {
  const handle = useMatches().at(-1)?.handle as { access?: Access } | undefined;
  return handle?.access;
}
