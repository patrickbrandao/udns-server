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
  /** Discards pending changes after asking and runs `next` (for switching views). */
  discardAndSwitch: (next: () => void) => void;
  canEdit: boolean;
  canAdminister: boolean;
}

export function useZone(): ZoneOutlet {
  return useOutletContext<ZoneOutlet>();
}
