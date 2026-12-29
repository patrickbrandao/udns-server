import { useOutletContext } from "react-router";
import type { RecordGroup } from "../../api/types";
import type { Drafts } from "../zone/drafts";

export interface RecordGroupOutlet {
  group: RecordGroup;
  reload: () => void;
  replace: (group: RecordGroup) => void;
  drop: () => void;
  drafts: Drafts;
  discardDrafts: () => void;
  canEdit: boolean;
  canManage: boolean;
}

export function useRecordGroup(): RecordGroupOutlet {
  return useOutletContext<RecordGroupOutlet>();
}
