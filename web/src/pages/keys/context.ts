import { useOutletContext } from "react-router";
import { api } from "../../api/client";
import type { KeysSummary, Zone } from "../../api/types";

export interface KeysOutlet {
  summary: KeysSummary;
  reloadSummary: () => void;
}

export function useKeysSummary(): KeysOutlet {
  return useOutletContext<KeysOutlet>();
}

/** Loads every visible page of zones until `next_cursor` is null so selectors never truncate at 100. */
export async function loadAllZones(signal: AbortSignal): Promise<Zone[]> {
  const all: Zone[] = [];
  let cursor: string | null = null;
  do {
    const page = await api.zones("", cursor, signal);
    all.push(...page.items);
    cursor = page.next_cursor;
  } while (cursor !== null);
  return all;
}
