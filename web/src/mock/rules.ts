import type { Change, Finding, GroupChange } from "./shapes";
import { ipBytesKey, parseIPRecord } from "../dns/ip";
import { absolute, nameError, relative } from "../dns/names";
import {
  canonicalType,
  checkValues,
  isEditableType,
  isGenericRData,
  parseRecord,
  ttlError,
  viewForbiddenTypes,
} from "../dns/records";
import {
  setKey,
  viewGroupSetIn,
  viewSet,
  viewSetIn,
  type StoredRecordGroup,
  type StoredView,
  type StoredZone,
} from "./state";

function checkChange(zone: string, change: Change, index: number, namedView: boolean): Finding[] {
  const { name, type } = change;
  const canon = canonicalType(type);
  const at = (field: string, detail: string): Finding => ({ index, field, name, type, detail });
  if (!isEditableType(canon)) return [at("type", `${change.type} cannot be edited.`)];
  if (namedView && viewForbiddenTypes.has(canon)) {
    return [at("type", `${canon} cannot be overridden in a view.`)];
  }
  const problems: Finding[] = [];
  const badName = change.name === "@" ? undefined : nameError(change.name, { wildcard: true });
  if (badName !== undefined) problems.push(at("name", badName));
  if (change.op === "delete") return problems;
  const badTtl = ttlError(String(change.ttl ?? 3600));
  if (badTtl !== undefined) problems.push(at("ttl", badTtl));
  const { records } = change;
  if (records.length === 0) problems.push(at("records", "A record set has at least one record."));
  const canonicalRecords = records.map((r) => {
    const bytes = parseIPRecord(canon, r);
    return bytes === undefined ? r : ipBytesKey(bytes);
  });
  if (new Set(canonicalRecords).size !== canonicalRecords.length) {
    problems.push(at("records", "The same record appears twice."));
  }
  for (const record of records) {
    if (isGenericRData(record)) continue;
    const values = parseRecord(canon, record);
    const problem =
      values === undefined ? "incomplete" : Object.values(checkValues(canon, values, zone))[0];
    if (problem !== undefined) problems.push(at("records", `"${record}": ${problem}`));
  }
  return problems;
}

/** Applies the zone rules of specs/005 to the zone that would result from the changes. */
export function checkZone(zone: StoredZone, changes: Change[], view?: StoredView): Finding[] {
  const problems = changes.flatMap((change, i) =>
    checkChange(zone.name, change, i, view !== undefined),
  );
  if (problems.length > 0) return problems;

  const active = new Map<
    string,
    { name: string; type: string; records: string[]; index: number }
  >();
  for (const set of zone.sets.values()) {
    if (viewSet(zone, set).active) {
      active.set(setKey(set.name, set.type), {
        name: set.name,
        type: set.type,
        records: set.value.records,
        index: -1,
      });
    }
  }
  if (view !== undefined) {
    for (const set of view.sets.values()) {
      if (viewSetIn(view.sets, set).active) {
        active.set(setKey(set.name, set.type), {
          name: set.name,
          type: set.type,
          records: set.value.records,
          index: -1,
        });
      }
    }
  }
  for (const [index, change] of changes.entries()) {
    const key = setKey(change.name, change.type);
    if (change.op === "delete") {
      if (view !== undefined) {
        const inherited = zone.sets.get(key);
        if (inherited !== undefined && viewSet(zone, inherited).active) {
          active.set(key, {
            name: inherited.name,
            type: inherited.type,
            records: inherited.value.records,
            index: -1,
          });
          continue;
        }
      }
      active.delete(key);
    } else {
      active.set(key, {
        name: change.name,
        type: change.type,
        records: change.records,
        index,
      });
    }
  }
  const missing = (type: string, detail: string): Finding => {
    const index = changes.findIndex((c) => c.op === "delete" && c.name === "@" && c.type === type);
    return { index: index < 0 ? null : index, field: null, name: "@", type, detail };
  };
  if (!active.has(setKey("@", "SOA"))) {
    problems.push(missing("SOA", "A zone needs its SOA record."));
  }
  if (!active.has(setKey("@", "NS"))) {
    problems.push(missing("NS", "A zone needs at least one NS record at its own name."));
  }
  const aliases = new Set(
    [...active.values()].filter((s) => s.type === "CNAME").map((s) => s.name),
  );
  for (const set of active.values()) {
    const { name, type } = set;
    const at = (index: number | undefined, field: string, detail: string): Finding => ({
      index: index === undefined || index < 0 ? null : index,
      field,
      name,
      type,
      detail,
    });
    const touched = [...active.values()].filter((s) => s.name === set.name && s.index >= 0);
    if (set.type === "CNAME" && set.name === "@") {
      problems.push(at(set.index, "type", "A CNAME is not allowed at the name of the zone."));
    }
    if (set.type !== "CNAME" && aliases.has(set.name) && touched.length > 0) {
      const detail = `"${name}" cannot have CNAME and ${type} at the same time.`;
      problems.push(at(touched[0]?.index, "type", detail));
    }
    if (["MX", "NS", "SRV"].includes(set.type) && set.index >= 0) {
      for (const record of set.records) {
        const target = record.split(" ").at(-1) ?? "";
        const inside = relative(absolute(target, zone.name), zone.name);
        if (inside !== undefined && aliases.has(inside)) {
          const detail = `${target} is a CNAME, and ${type} cannot point to one.`;
          problems.push(at(set.index, "records", detail));
        }
      }
    }
  }
  return problems;
}

const singletonTypes = new Set(["CNAME", "DNAME", "SOA"]);

export interface GroupCheckResult {
  code?: "group_apex_ns_forbidden" | "group_merge_singleton" | "invalid_request";
  problems: Finding[];
}

/** Validates Record Group RRset changes (specs/021 §1 and §3). */
export function checkGroupChanges(
  group: StoredRecordGroup,
  changes: GroupChange[],
): GroupCheckResult {
  const problems: Finding[] = [];
  let code: GroupCheckResult["code"];

  const setCode = (next: NonNullable<GroupCheckResult["code"]>) => {
    code ??= next;
  };

  for (const [index, change] of changes.entries()) {
    const { name, type } = change;
    const canon = canonicalType(type);
    const at = (field: string, detail: string): Finding => ({ index, field, name, type, detail });
    if (canon === "SOA") {
      setCode("invalid_request");
      problems.push(at("type", "SOA records are not allowed in a record group."));
      continue;
    }
    if (!isEditableType(canon)) {
      setCode("invalid_request");
      problems.push(at("type", `${change.type} cannot be edited.`));
      continue;
    }
    if (name !== "@") {
      if (name.endsWith(".")) {
        setCode("invalid_request");
        problems.push(at("name", "Must be a relative owner name without a final dot, or @."));
      } else {
        const badName = nameError(name, { wildcard: true });
        if (badName !== undefined) {
          setCode("invalid_request");
          problems.push(at("name", badName));
        }
      }
    }
    if (change.op === "delete") continue;
    if (name === "@" && canon === "NS" && !group.allowApexNS) {
      setCode("group_apex_ns_forbidden");
      problems.push(
        at(
          "type",
          "Apex NS records (@ NS) are forbidden unless allow_apex_ns is enabled on this group.",
        ),
      );
      continue;
    }
    if (change.merge === true && singletonTypes.has(canon)) {
      setCode("group_merge_singleton");
      problems.push(
        at("merge", "Merge cannot be enabled on singleton record types (CNAME, DNAME, SOA)."),
      );
      continue;
    }
    const badTtl = ttlError(String(change.ttl ?? 3600));
    if (badTtl !== undefined) {
      setCode("invalid_request");
      problems.push(at("ttl", badTtl));
    }
    if (change.records.length === 0) {
      setCode("invalid_request");
      problems.push(at("records", "A record set has at least one record."));
      continue;
    }
    if (canon === "CNAME" && name === "@") {
      setCode("invalid_request");
      problems.push(at("type", "A CNAME is not allowed at the apex (@)."));
    }
    const canonicalRecords = change.records.map((r) => {
      const bytes = parseIPRecord(canon, r);
      return bytes === undefined ? r : ipBytesKey(bytes);
    });
    if (new Set(canonicalRecords).size !== canonicalRecords.length) {
      setCode("invalid_request");
      problems.push(at("records", "The same record appears twice."));
    }
    for (const record of change.records) {
      if (isGenericRData(record)) continue;
      const values = parseRecord(canon, record);
      const problem =
        values === undefined ? "incomplete" : Object.values(checkValues(canon, values, ""))[0];
      if (problem !== undefined) {
        setCode("invalid_request");
        problems.push(at("records", `"${record}": ${problem}`));
      }
    }
  }
  if (problems.length > 0) return { ...(code ? { code } : {}), problems };

  // Check intra-group CNAME exclusivity.
  const active = new Map<string, { name: string; type: string; index: number }>();
  for (const set of group.sets.values()) {
    if (viewGroupSetIn(group.sets, set).active) {
      active.set(setKey(set.name, set.type), { name: set.name, type: set.type, index: -1 });
    }
  }
  for (const [index, change] of changes.entries()) {
    const key = setKey(change.name, change.type);
    if (change.op === "delete") active.delete(key);
    else active.set(key, { name: change.name, type: change.type, index });
  }
  const aliases = new Set(
    [...active.values()].filter((s) => s.type === "CNAME").map((s) => s.name),
  );
  for (const set of active.values()) {
    const touched = [...active.values()].filter((s) => s.name === set.name && s.index >= 0);
    if (set.type !== "CNAME" && aliases.has(set.name) && touched.length > 0) {
      setCode("invalid_request");
      problems.push({
        index: touched[0]?.index ?? null,
        field: "type",
        name: set.name,
        type: set.type,
        detail: `"${set.name}" cannot have CNAME and ${set.type} at the same time in a record group.`,
      });
    }
  }
  return { ...(code ? { code } : {}), problems };
}

const commonPasswords = new Set(["password1234", "123456789012", "qwertyuiop12", "administrator"]);

/** Password rules of specs/010. */
export function passwordProblem(username: string, password: string): string | undefined {
  if (password.length < 12 || password.length > 128) {
    return "A password has from 12 to 128 characters.";
  }
  if (password.toLowerCase().includes(username.toLowerCase())) {
    return "The password cannot contain the user name.";
  }
  if (commonPasswords.has(password.toLowerCase())) {
    return "This password is too common.";
  }
  return undefined;
}
