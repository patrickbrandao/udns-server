import { api } from "../../api/client";
import type { RecordGroup } from "../../api/types";
import { addressPart, type AnyText } from "../../untrusted";

/** Address of a record group, or of one of its sections. */
export function groupPath(name: AnyText, section = ""): string {
  const base = `/record-groups/${addressPart(name)}`;
  return section === "" ? base : `${base}/${section}`;
}

export interface RecordGroupOptions {
  items: RecordGroup[];
  truncated: boolean;
}

/** Loads available record groups across paginated responses (up to 10 pages / 1,000 groups). */
export async function fetchRecordGroupOptions(
  signal: AbortSignal,
  maxPages = 10,
): Promise<RecordGroupOptions> {
  const items: RecordGroup[] = [];
  let cursor: string | null = null;
  for (let page = 0; page < maxPages; page++) {
    const res = await api.listRecordGroups("", cursor, signal);
    items.push(...res.items);
    if (res.next_cursor === null) {
      return { items, truncated: false };
    }
    cursor = res.next_cursor;
  }
  return { items, truncated: true };
}
