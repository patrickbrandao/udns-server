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
  /** Drops every pending change, after asking. */
  discardDrafts: () => void;
  canEdit: boolean;
  canAdminister: boolean;
}

export function useZone(): ZoneOutlet {
  return useOutletContext<ZoneOutlet>();
}
