/**
 * Display-only UI preferences persisted in browser localStorage (specs/011, specs/024).
 *
 * Only closed allowlisted UI keys and values are ever read or written here: never tokens,
 * credentials, zone names, or DNS record data. Every storage access is wrapped in try/catch
 * so restricted or full browser storage falls back cleanly to defaults.
 */

export type PerPageChoice = 25 | 50 | 100 | 250 | 500 | 1000 | "all";
export type PerPageScreen =
  "zones" | "records" | "groups" | "zoneCertificates" | "managedKeys" | "certificateHistory";
export type ZonesViewMode = "list" | "tree";

export const PER_PAGE_OPTIONS: readonly PerPageChoice[] = [25, 50, 100, 250, 500, 1000, "all"];
export const SEARCH_PER_PAGE_OPTIONS: readonly number[] = [25, 50, 100, 250, 500];

const PER_PAGE_KEYS: Record<PerPageScreen, string> = {
  zones: "udns.perPage.zones",
  records: "udns.perPage.records",
  groups: "udns.perPage.groups",
  zoneCertificates: "udns.perPage.zoneCertificates",
  managedKeys: "udns.perPage.managedKeys",
  certificateHistory: "udns.perPage.certificateHistory",
};

const ZONES_VIEW_KEY = "udns.zonesView";

/** Closed set of localStorage keys this interface is ever permitted to write (specs/011, specs/024). */
export const ALLOWED_UI_PREFERENCE_KEYS: ReadonlySet<string> = new Set([
  ...Object.values(PER_PAGE_KEYS),
  ZONES_VIEW_KEY,
]);

const validPerPageStrings = new Set<string>(PER_PAGE_OPTIONS.map((v) => String(v)));

/** Parses a stored or URL per_page string into a valid PerPageChoice, or undefined. */
export function parsePerPageChoice(raw: string | null | undefined): PerPageChoice | undefined {
  if (raw === null || raw === undefined) return undefined;
  const trimmed = raw.trim().toLowerCase();
  if (!validPerPageStrings.has(trimmed)) return undefined;
  return trimmed === "all" ? "all" : (Number(trimmed) as Exclude<PerPageChoice, "all">);
}

/** Parses a positive integer page size within [1, max] or "all" when allowed. */
export function parsePerPageParam(
  raw: string | null | undefined,
  max: number,
  allowAll: boolean,
): number | "all" | undefined {
  if (raw === null || raw === undefined) return undefined;
  const trimmed = raw.trim().toLowerCase();
  if (allowAll && trimmed === "all") return "all";
  if (!/^[1-9]\d{0,3}$/.test(trimmed)) return undefined;
  const n = Number(trimmed);
  return n >= 1 && n <= max ? n : undefined;
}

export function readPerPagePreference(screen: PerPageScreen): PerPageChoice | undefined {
  try {
    return parsePerPageChoice(window.localStorage.getItem(PER_PAGE_KEYS[screen]));
  } catch {
    return undefined;
  }
}

export function writePerPagePreference(screen: PerPageScreen, value: PerPageChoice): void {
  try {
    window.localStorage.setItem(PER_PAGE_KEYS[screen], String(value));
  } catch {
    // Ignore storage failures (private browsing, disabled storage, or quota exceeded).
  }
}

export function readZonesViewPreference(): ZonesViewMode | undefined {
  try {
    const stored = window.localStorage.getItem(ZONES_VIEW_KEY);
    return stored === "list" || stored === "tree" ? stored : undefined;
  } catch {
    return undefined;
  }
}

export function writeZonesViewPreference(mode: ZonesViewMode): void {
  try {
    window.localStorage.setItem(ZONES_VIEW_KEY, mode);
  } catch {
    // Ignore storage failures.
  }
}
