import { untrusted, type Untrusted } from "../untrusted";
import codes from "./problem-codes.json";
import { isInstant, isNumber, isObject, isRRset, isString, isText } from "./shapes";
import type { Conflict, Finding, GroupInUseZoneRef, Problem } from "./types";

/*
 * Reads the body of an error. What does not have the right form is left out: an error is
 * explained with what can be read of it.
 */

/** The longest text of an error that is shown: the rest would push the page out of the screen. */
const longest = 1000;

/** The code of an error that does not have one. */
const unknownCode = "unknown";

/**
 * A code of `x-problem-codes`, in openapi.yaml. Each one has one status, and says whether the
 * request did nothing. TestContractCodes, in web/problemcodes_test.go, compares the file with the
 * contract, and writes it.
 */
export type ProblemCode = keyof typeof codes;

/** The status that the API gives with each code. */
export const statusOf = (code: ProblemCode): number => codes[code].status;

const isCode = (code: string): code is ProblemCode => Object.hasOwn(codes, code);

/** Human-readable English explanations for contract problem codes (specs/020, specs/021, specs/022). */
export const problemMessages: Partial<Record<ProblemCode, string>> = {
  group_in_use: "This record group is still attached to one or more zones or views.",
  duplicate_record_group: "This record group is already attached to the target zone or view.",
  group_apex_ns_forbidden:
    "Apex NS records (@ NS) are not allowed unless Allow apex NS is enabled in group settings.",
  group_merge_singleton: "Merge cannot be enabled on singleton record types (CNAME, DNAME, SOA).",
  too_many_record_groups: "A zone or named view can have at most 32 attached record groups.",
  view_access_denied:
    "Your account or token has access to specific named views of this zone, not the default view.",
  zone_suffix_forbidden:
    "This zone name does not match any allowed suffix configured on the target tenant.",
  quota_exceeded: "This operation would exceed a resource quota configured on the tenant.",
  tenant_in_use: "This tenant still has assigned zones, record groups, or members.",
  reauth_required: "Confirm your current password before performing this sensitive key operation.",
  key_tag_collision: "A DNSSEC key with the same key tag already exists in this zone.",
  read_only_secret_source:
    "This secret comes from a read-only source and cannot be modified through the API.",
  tls_not_configured: "No server TLS certificate is configured on this server.",
  acme_not_configured: "ACME automatic certificate management is not configured on this server.",
  no_pending_csr: "There is no pending TLS certificate signing request on this server.",
  invalid_regex: "The regular expression in the search query is not valid RE2 syntax.",
  zone_certificate_ineligible:
    "Automatic certificates are only supported for active forward primary zones.",
  zone_certificate_disabled:
    "Automatic zone certificates are disabled in the server configuration.",
  key_in_use: "This managed key is currently bound to an active certificate and cannot be deleted.",
  caa_blocked: "Zone CAA records block certificate issuance for the selected ACME profile.",
  delegation_not_ready:
    "Public DNS delegation for this zone is not ready yet; certificate issuance is waiting.",
  cluster_quorum_not_met:
    "Cluster quorum is not met; certificate issuance is paused until enough peers reconnect.",
  acme_operation_not_supported: "The selected ACME CA does not support this operation.",
};

/** Default English explanation for a contract problem code, when one is defined. */
export function problemMessage(code: string): string | undefined {
  return isCode(code) ? problemMessages[code] : undefined;
}

/** Whether it is this problem of the API, and not one of somebody else with the same code. */
export function isProblem({ code, status }: Problem, wanted: ProblemCode): boolean {
  return code === wanted && status === statusOf(wanted);
}

/**
 * Whether it is sure that the request did nothing. Only the contract says that, code by code: a
 * code that is not there may be of who is in the middle, or of another version of the server.
 */
export function nothingDone(problem: Problem): boolean {
  const { code } = problem;
  return isCode(code) && isProblem(problem, code) && codes[code].done === "nothing";
}

/** The most errors about the parts of a request that are read. */
const most = 100;

/** A text to show, not too long, or undefined when there is nothing in it to read. */
function readText(value: unknown): Untrusted | undefined {
  if (!isString(value) || value.trim() === "") return undefined;
  if (value.length <= longest) return untrusted(value);
  // Not in the middle of a character, which would then look like something hidden.
  const start = value.slice(0, longest).replace(/[\p{M}\p{Cf}\p{Cs}\s]+$/u, "");
  return start === "" ? undefined : untrusted(`${start}…`);
}

function readItem(value: unknown): Finding[] {
  if (!isObject(value)) return [];
  const { index, field, name, type } = value;
  const detail = readText(value.detail);
  if (detail === undefined) return [];
  return [
    {
      index: isNumber(index) ? index : null,
      field: isText(field) ? field : null,
      name: readText(name) ?? null,
      type: isText(type) ? type : null,
      detail,
    },
  ];
}

/** The first ones, and how many are not there: the next attempt brings them. */
function readItems(values: unknown[]): Finding[] {
  const items = values.slice(0, most).flatMap(readItem);
  const rest = values.length - most;
  if (rest <= 0) return items;
  const detail = untrusted(`Errors not shown here: ${String(rest)}.`);
  return [...items, { index: null, field: null, name: null, type: null, detail }];
}

function readConflict(value: unknown): Conflict[] {
  if (!isObject(value)) return [];
  const { index, name, type, current } = value;
  if (!isNumber(index) || !isString(name) || !isText(type)) return [];
  if (current !== null && !isRRset(current)) return [];
  return [{ index, name: untrusted(name), type, current }];
}

function readInUseZone(value: unknown): GroupInUseZoneRef[] {
  if (!isObject(value)) return [];
  const { zone, view } = value;
  if (!isString(zone) || !(view === null || isText(view))) return [];
  return [{ zone: untrusted(zone), view }];
}

/**
 * The problem in the body of an answer with this HTTP status, or undefined when the body is not
 * one. The status is always the one of the answer: the copy in the body may be wrong.
 */
export function readProblem(body: unknown, status: number): Problem | undefined {
  if (!isObject(body) || !(isString(body.detail) || isString(body.title))) return undefined;
  const { type, code, errors, conflicts } = body;
  const parsedCode = isText(code) && code !== "" ? code : unknownCode;
  const detail = readText(body.detail);
  return {
    type: isText(type) ? type : "about:blank",
    title:
      readText(body.title) ??
      untrusted(
        `The server answered with an error, without saying why (HTTP status ${String(status)}).`,
      ),
    ...(detail === undefined ? {} : { detail }),
    status,
    code: parsedCode,
    ...(Array.isArray(errors) ? { errors: readItems(errors) } : {}),
    ...(Array.isArray(conflicts) ? { conflicts: conflicts.flatMap(readConflict) } : {}),
    ...(body.current === null || isObject(body.current) ? { current: body.current } : {}),
    ...(body.available_at === null || isInstant(body.available_at)
      ? { available_at: body.available_at }
      : {}),
    ...(isNumber(body.zone_count) ? { zone_count: body.zone_count } : {}),
    ...(Array.isArray(body.zones)
      ? { zones: body.zones.slice(0, most).flatMap(readInUseZone) }
      : {}),
  };
}

/** When to try again, in words, from the header `Retry-After`: seconds, or a date. */
export function readRetry(headers: Headers): string | undefined {
  const value = headers.get("Retry-After")?.trim() ?? "";
  if (!/^\d+$|^\w{3}, \d\d \w{3} \d{4} \d\d:\d\d:\d\d GMT$/.test(value)) return undefined;
  // A date is compared with the clock of who sent it, and not with the one of the browser.
  const sent = Date.parse(headers.get("Date") ?? "");
  const seconds = /^\d+$/.test(value)
    ? Number(value)
    : Math.ceil((Date.parse(value) - (Number.isNaN(sent) ? Date.now() : sent)) / 1000);
  if (!(seconds >= 1)) return undefined;
  const [size, unit] =
    seconds < 100 ? [1, "second"] : seconds < 6000 ? [60, "minute"] : [3600, "hour"];
  const count = Math.ceil(seconds / size);
  // Nobody asks for more than some days: it is a mistake, and not something to wait for.
  if (count > 240) return undefined;
  return `You can try again in ${String(count)} ${unit}${count === 1 ? "" : "s"}.`;
}
