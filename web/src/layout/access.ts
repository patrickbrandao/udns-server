import { useMatches } from "react-router";
import type {
  Account,
  DefaultViewRole,
  MeTenant,
  Role,
  Zone,
  ZoneCapabilities,
} from "../api/types";

/**
 * Who a page is for, by the roles of specs/010 and specs/022. Every page of `routes.tsx` declares
 * one, and a page without it is shown to nobody. The API is what refuses: here the interface only
 * avoids offering what would be refused.
 */
export type Access =
  /** Also with nobody signed in. */
  | "anyone"
  /** Any account. */
  | "account"
  | "administrator"
  /** Global administrators and any member of at least one tenant. */
  | "tenant-member"
  /** Global administrators and administrators of at least one tenant. */
  | "tenant-admin"
  /** Whoever sees the zone of the address, and who has at least that role in it. */
  | "zone-viewer"
  | "zone-editor"
  | "zone-administrator";

const zoneRoles: Partial<Record<Access, readonly Role[]>> = {
  "zone-viewer": ["viewer", "editor", "zone_admin", "administrator"],
  "zone-editor": ["editor", "zone_admin", "administrator"],
  "zone-administrator": ["zone_admin", "administrator"],
};

/** Tenants where the account holds the `tenant_admin` role. */
export function adminTenants(account: Account): MeTenant[] {
  return (account.tenants ?? []).filter((t) => t.role === "tenant_admin");
}

/** Whether the account is a `tenant_admin` in at least one tenant. */
export function isTenantAdmin(account: Account): boolean {
  return adminTenants(account).length > 0;
}

/** Whether the account may see the Tenants section (Global Admin or any tenant member). */
export function canSeeTenants(account: Account): boolean {
  return account.administrator || (account.tenants?.length ?? 0) > 0;
}

/** Whether the account may see the Record groups navigation entry. */
export function canSeeRecordGroups(account: Account): boolean {
  return (
    account.administrator || (account.accessible_group_count ?? 0) > 0 || isTenantAdmin(account)
  );
}

/** Effective zone capabilities, falling back to role defaults when omitted. */
export function zoneCapabilities(zone: Zone): ZoneCapabilities {
  if (zone.capabilities) return zone.capabilities;
  if (zone.role === "administrator" || zone.role === "zone_admin") {
    return {
      manage_dnssec: true,
      manage_views: true,
      manage_transfers: true,
      manage_tsig: true,
      manage_groups_binding: true,
      manage_generate: true,
      manage_options: true,
      manage_certificates: true,
      download_certificates: true,
    };
  }
  return {
    manage_dnssec: false,
    manage_views: false,
    manage_transfers: false,
    manage_tsig: zone.role === "editor",
    manage_groups_binding: zone.role === "editor",
    manage_generate: false,
    manage_options: false,
    manage_certificates: false,
    download_certificates: false,
  };
}

/** Whether the account may open the page, as far as it is known without reading the zone. */
export function accountMayOpen(access: Access | undefined, account: Account): boolean {
  if (access === undefined) return false;
  if (access === "administrator") return account.administrator;
  if (access === "tenant-admin") return account.administrator || isTenantAdmin(account);
  if (access === "tenant-member") return canSeeTenants(account);
  return true;
}

/** Whether somebody with this role in the zone may open the page. */
export function roleMayOpen(access: Access | undefined, role: Role): boolean {
  return access !== undefined && (zoneRoles[access]?.includes(role) ?? false);
}

/** Whether the caller may open a zone section given the zone's role and granular capabilities. */
export function zoneMayOpen(access: Access | undefined, zone: Zone): boolean {
  if (access === undefined) return false;
  if (access === "zone-viewer") return roleMayOpen(access, zone.role);
  const caps = zoneCapabilities(zone);
  if (access === "zone-editor") return caps.manage_tsig;
  if (access === "zone-administrator") return caps.manage_options;
  return roleMayOpen(access, zone.role);
}

/**
 * Effective role for a specific view (`""` means `@default`).
 * Fail-closed for named views when `viewRole` is unknown (e.g. while `listViews` is loading or failed).
 */
export function effectiveViewRole(
  zone: Zone,
  viewName: string,
  viewRole?: DefaultViewRole,
): DefaultViewRole | null {
  if (viewName === "") {
    if (zone.default_view_role !== undefined) return zone.default_view_role;
    return zone.role === "administrator" || zone.role === "zone_admin"
      ? "zone_admin"
      : zone.role === "editor"
        ? "editor"
        : "viewer";
  }
  if (viewRole !== undefined) return viewRole;
  return null;
}

/** Whether the account may delete or clone the zone (Global Admin or `tenant_admin` of its tenant). */
export function canManageZoneLifecycle(account: Account, zone: Zone): boolean {
  if (account.administrator) return true;
  if (!zone.tenant_id) return false;
  return (account.tenants ?? []).some(
    (t) => t.slug === zone.tenant_id && t.role === "tenant_admin",
  );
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
