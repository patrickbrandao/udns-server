import type { SearchRecordMatch } from "../api/types";
import { addressPart, joined, type AnyText } from "../untrusted";
import { groupPath } from "./groups/path";
import { zonePath } from "./zone/path";

function withParams(base: string, pairs: readonly [string, string | undefined][]): string {
  const parts = pairs
    .filter(([, v]) => v !== undefined && v !== "")
    .map(([k, v]) => `${k}=${v ?? ""}`);
  return parts.length === 0 ? base : `${base}?${parts.join("&")}`;
}

/** Deep-link to a specific record set inside a zone/view, highlighted on arrival. */
export function zoneRecordHref(
  zone: AnyText,
  relativeName: AnyText,
  type: string,
  view?: string | null,
): string {
  const cleanView =
    view !== undefined && view !== null && view !== "" && view !== "@default" ? view : undefined;
  return withParams(zonePath(zone), [
    ["view", cleanView !== undefined ? encodeURIComponent(cleanView) : undefined],
    ["highlight", addressPart(joined`${relativeName}:${type}`)],
  ]);
}

/** Deep-link to a specific host/subdomain filter inside a zone/view. */
export function zoneHostHref(zone: AnyText, relativeName: AnyText, view?: string | null): string {
  const cleanView =
    view !== undefined && view !== null && view !== "" && view !== "@default" ? view : undefined;
  return withParams(zonePath(zone), [
    ["view", cleanView !== undefined ? encodeURIComponent(cleanView) : undefined],
    ["name", addressPart(relativeName)],
  ]);
}

/** Deep-link to a specific record set inside a Record Group, highlighted on arrival. */
export function groupRecordHref(group: AnyText, relativeName: AnyText, type: string): string {
  return withParams(groupPath(group), [
    ["highlight", addressPart(joined`${relativeName}:${type}`)],
  ]);
}

/** Deep-link to a zone's $GENERATE screen, optionally highlighting a rule and simulating an FQDN. */
export function generateRuleHref(
  zone: AnyText,
  options: { view?: string | null; rule?: string | null; test?: AnyText | null } = {},
): string {
  const cleanView =
    options.view !== undefined &&
    options.view !== null &&
    options.view !== "" &&
    options.view !== "@default"
      ? options.view
      : undefined;
  return withParams(zonePath(zone, "generate"), [
    ["view", cleanView !== undefined ? encodeURIComponent(cleanView) : undefined],
    [
      "rule",
      options.rule !== undefined && options.rule !== null && options.rule !== ""
        ? encodeURIComponent(options.rule)
        : undefined,
    ],
    [
      "test",
      options.test !== undefined && options.test !== null ? addressPart(options.test) : undefined,
    ],
  ]);
}

/** Resolves the primary deep-link target for a global search result (specs/024 §3). */
export function searchMatchHref(match: SearchRecordMatch): string {
  if (match.kind === "group_record" && match.source_group !== null) {
    return groupRecordHref(match.source_group, match.name, match.type);
  }
  if (match.zone !== null) {
    if (match.origin === "generate") {
      return generateRuleHref(match.zone, {
        view: match.view,
        rule: match.generate_rule_id,
        test: match.fqdn ?? match.name,
      });
    }
    return zoneRecordHref(match.zone, match.name, match.type, match.view);
  }
  if (match.source_group !== null) {
    return groupRecordHref(match.source_group, match.name, match.type);
  }
  return "/zones";
}

/** Parses `?highlight=<relative_name>:<type>` into normalized { name, type }, or undefined. */
export function parseHighlightParam(
  rawParam: string | null,
): { name: string; type: string } | undefined {
  if (rawParam === null) return undefined;
  const trimmed = rawParam.trim();
  const sep = trimmed.lastIndexOf(":");
  if (sep <= 0 || sep >= trimmed.length - 1) return undefined;
  const name = trimmed.slice(0, sep).trim().toLowerCase();
  const type = trimmed
    .slice(sep + 1)
    .trim()
    .toUpperCase();
  if (name === "" || type === "") return undefined;
  return { name, type };
}
