import { useOutletContext } from "react-router";
import type { Zone } from "../../api/types";
import type { Drafts } from "./drafts";

export interface ZoneOutlet {
  zone: Zone;
  /** Reads the zone again after a change. */
  reload: () => void;
  replace: (zone: Zone) => void;
  drop: () => void;
  drafts: Drafts;
  /** Named view the pending changes belong to, or "" for the default view. */
  draftView: string;
  /** Records which view the records screen is showing when no changes are pending. */
  syncView: (view: string) => void;
  /** Drops every pending change, after asking. */
  discardDrafts: () => void;
  canEdit: boolean;
  canAdminister: boolean;
  /** False when the caller has explicit named views only (`default_view_role === null`). */
  hasDefaultView: boolean;
  /** First accessible named view (used to redirect away from `@default` when `!hasDefaultView`). */
  firstAllowedView: string;
  canManageDnssec: boolean;
  canManageViews: boolean;
  canManageTransfers: boolean;
  canManageTsig: boolean;
  canManageGroupsBinding: boolean;
  canManageGenerate: boolean;
  canManageOptions: boolean;
  canManageCertificates: boolean;
  canDownloadCertificates: boolean;
  /** Global Admin or `tenant_admin` of the zone's tenant (delete/clone). */
  canManageZone: boolean;
}

export function useZone(): ZoneOutlet {
  return useOutletContext<ZoneOutlet>();
}
