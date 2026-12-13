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

/** What `routes.tsx` declares about a page. */
export interface PageHandle {
  access: Access;
  /** Its path below the route around it, "" for the address of that route itself. */
  path: string;
}

/**
 * What the page of the current address declares. The router decides which page that is: the
 * address may also have other letter case, escapes or a slash at the end.
 */
export function usePageHandle(): Partial<PageHandle> {
  return (useMatches().at(-1)?.handle as PageHandle | undefined) ?? {};
}

/**
 * The route of `Layout` declares this: it refuses by itself the pages that the account cannot
 * open, inside its frame. `Root` does it for the pages of every other route.
 */
export interface FrameHandle {
  guards: true;
}

/** Whether a route around the page decides who opens it. */
export function useIsGuarded(): boolean {
  return useMatches().some(({ handle }) => (handle as FrameHandle | undefined)?.guards === true);
}
