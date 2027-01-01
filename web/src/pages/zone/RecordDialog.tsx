import { useCallback, useMemo, useState } from "react";
import { CERT_ELIGIBLE_RECORD_TYPES } from "../../api/algorithms";
import { isInstant } from "../../api/shapes";
import type { Conflict, RRset } from "../../api/types";
import { contactPreview } from "../../dns/mailbox";
import { absolute, nameError, nameErrorIn, relative } from "../../dns/names";
import {
  allRecordTypes,
  canonicalType,
  checkValues,
  customTypeError,
  describeTtl,
  emptyValues,
  formatRecord,
  hasStructuredForm,
  isGenericRData,
  normalizeTxtRecord,
  parseRecord,
  readStored,
  recordType,
  ttlError,
  untouchedFields,
  viewForbiddenTypes,
  type Field,
  type Stored,
  type Values,
} from "../../dns/records";
import { Button } from "../../ui/Button";
import { Data, DataList } from "../../ui/Data";
import { Dialog } from "../../ui/Dialog";
import { Value } from "../../ui/Diff";
import { Notice } from "../../ui/Notice";
import { Checkbox, SelectField, TextAreaField, TextField } from "../../ui/fields";
import { useUnsaved, useUnsavedRegistry } from "../../ui/unsaved";
import { exact, plain, untrusted, type AnyText, type Untrusted } from "../../untrusted";
import { draftKey, type Draft, type DraftMeta } from "./drafts";
import { OnlyReads } from "./OnlyReads";
import { MetadataSummary } from "./ReviewDialog";

export interface OverrideSeed {
  name: Untrusted;
  type: string;
  ttl: number;
  records: Untrusted[];
  sourceGroup?: string | undefined;
  fromDefaultView?: boolean | undefined;
  fromGenerate?: boolean | undefined;
  merge?: boolean | undefined;
}

interface RecordDialogProps {
  zoneName: AnyText;
  /** Named view being edited, or undefined for the default view. */
  view?: string | undefined;
  /** When set, edits a Record Group RRset with relative owners, merge flag, and {{zone}} hints. */
  groupMode?: { allowApexNS: boolean } | undefined;
  /** Pre-fills a new local override from an inherited group, template, or default-view record. */
  overrideSeed?: OverrideSeed | undefined;
  /** Record groups whose merge=true records are combined with this direct RRset at answer time. */
  mergedFrom?: readonly AnyText[] | undefined;
  /** The set to edit, with the value typed so far; undefined for a new one. */
  draft?: Draft | undefined;
  /** The set was changed by somebody else after it was read. */
  conflict?: Conflict | undefined;
  /** Whether the account changes the zone: its role may be another one since the form opened. */
  canEdit: boolean;
  /** Whether DNS-01 per-record automatic certificates are enabled on this zone (F23). */
  zoneDns01Enabled?: boolean | undefined;
  /** Whether the set is already on the list, saved or pending. */
  isTaken: (key: string) => boolean;
  onApply: (draft: Draft) => void;
  onClose: () => void;
}

interface Entry {
  id: number;
  values: Values;
  /** Text the values came from, kept when they were not touched. */
  source: string | undefined;
  /** True only when accepted as raw RFC 3597 `\# ...` syntax in text mode. */
  raw?: true;
}

let lastId = 0;
function entry(type: string, source?: string): Entry {
  lastId += 1;
  const values = source === undefined ? undefined : parseRecord(type, source);
  return { id: lastId, values: values ?? emptyValues(type), source };
}

/** Where the records of a form are, which says how its entries are read and written. */
interface Place {
  type: string;
  zone: string;
  /** Records that the set had when the form opened. */
  stored: Stored;
}

function untouchedOf({ type, stored }: Place, { values, source }: Entry): Values {
  return untouchedFields(type, values, source, stored);
}

/** Text of an entry. A stored record that nobody touched stays as it was. */
function entryText(place: Place, e: Entry): string {
  const { type, zone, stored } = place;
  if (e.raw && e.source !== undefined) return e.source.trim();
  const untouched = untouchedOf(place, e);
  const whole = Object.keys(e.values).every((key) => untouched[key] !== undefined);
  return whole && e.source !== undefined && stored.records.has(e.source)
    ? e.source
    : formatRecord(type, e.values, zone, untouched);
}

/** Text of every entry that has something in it (or came from a stored record such as `TXT ""`), one per line. */
function entriesText(place: Place, entries: Entry[]): string {
  return entries
    .filter((e) => e.source !== undefined || Object.values(e.values).some((v) => v !== ""))
    .map((e) => entryText(place, e))
    .join("\n");
}

/** Sentinel option value in the Type selector for entering an arbitrary RFC 3597 TYPEnnn. */
const CUSTOM_TYPE = "__custom__";

/** Form to create or change a record set, by fields or as text. */
export function RecordDialog({
  zoneName,
  view,
  groupMode,
  overrideSeed,
  mergedFrom,
  draft,
  conflict,
  canEdit,
  zoneDns01Enabled = false,
  isTaken,
  onApply,
  onClose,
}: RecordDialogProps) {
  // The fields and the rules of DNS need strings. What is shown goes through the fields, which
  // draw every string with its marks.
  const isGroup = groupMode !== undefined;
  const zone = isGroup ? "" : exact(zoneName);
  const lockedIdentity = draft !== undefined || overrideSeed !== undefined;
  const start =
    draft?.value ??
    draft?.base ??
    (overrideSeed !== undefined ? { ttl: overrideSeed.ttl, records: overrideSeed.records } : null);
  const initialType = draft
    ? canonicalType(draft.type)
    : overrideSeed
      ? canonicalType(overrideSeed.type)
      : "A";
  const [name, setName] = useState("");
  const [type, setType] = useState(initialType);
  const [customType, setCustomType] = useState("");
  const [ttl, setTtl] = useState(String(start?.ttl ?? 3600));
  const effectiveType = type === CUSTOM_TYPE ? canonicalType(customType) : type;
  const structured = type !== CUSTOM_TYPE && hasStructuredForm(effectiveType);
  // The form shows what the set had when it opened, whatever happens to it meanwhile.
  const [original] = useState(() => (start?.records ?? []).map((r) => exact(r)));
  const stored = useMemo(
    () => readStored(effectiveType, lockedIdentity ? original : []),
    [effectiveType, lockedIdentity, original],
  );
  const [entries, setEntries] = useState<Entry[]>(() =>
    start === null || original.length === 0
      ? [entry(initialType)]
      : original.map((r) => entry(initialType, r)),
  );
  const [text, setText] = useState<string | undefined>(() =>
    !hasStructuredForm(initialType) || original.some(isGenericRData)
      ? original.join("\n")
      : undefined,
  );
  const initialDisabled = draft?.meta?.disabled ?? Boolean(draft?.base?.disabled);
  const initialComment =
    draft?.meta?.comment !== undefined
      ? exact(draft.meta.comment)
      : draft?.base?.comment === undefined
        ? ""
        : exact(draft.base.comment);
  const initialExpiresAt =
    draft?.meta?.expires_at !== undefined
      ? (draft.meta.expires_at ?? "")
      : (draft?.base?.expires_at ?? "");
  const initialAutoHints = draft?.meta?.auto_hints ?? Boolean(draft?.base?.auto_hints);
  const initialSyncPtr = Boolean(draft?.meta?.sync_ptr);
  const initialWeights = (
    draft?.meta?.weights !== undefined ? (draft.meta.weights ?? []) : (draft?.base?.weights ?? [])
  ).join(", ");
  const initialOverrideGroups =
    draft?.meta?.override_groups ??
    (overrideSeed !== undefined
      ? Boolean(overrideSeed.merge)
      : Boolean(draft?.base?.override_groups));
  const initialMerge = draft?.meta?.merge ?? Boolean(draft?.base?.merge);
  const initialAutoCertificate =
    draft?.meta?.auto_certificate ?? Boolean(draft?.base?.auto_certificate);
  const initialCertKeyId =
    draft?.meta?.certificate_key_id !== undefined
      ? exact(draft.meta.certificate_key_id)
      : (draft?.base?.certificate_key_id ?? "");
  const initialCertProfile =
    draft?.meta?.certificate_profile !== undefined
      ? exact(draft.meta.certificate_profile)
      : (draft?.base?.certificate_profile ?? "");
  const [disabled, setDisabled] = useState(initialDisabled);
  const [comment, setComment] = useState(initialComment);
  const [expiresAt, setExpiresAt] = useState(initialExpiresAt);
  const [autoHints, setAutoHints] = useState(initialAutoHints);
  const [syncPtr, setSyncPtr] = useState(initialSyncPtr);
  const [weightsText, setWeightsText] = useState(initialWeights);
  const [overrideGroups, setOverrideGroups] = useState(initialOverrideGroups);
  const [merge, setMerge] = useState(initialMerge);
  const [autoCertificate, setAutoCertificate] = useState(initialAutoCertificate);
  const [certKeyId, setCertKeyId] = useState(initialCertKeyId);
  const [certProfile, setCertProfile] = useState(initialCertProfile);
  const [problems, setProblems] = useState<Record<string, string>>({});

  const definition = recordType(effectiveType);
  const place: Place = { type: effectiveType, zone, stored };
  const finalName = draft
    ? exact(draft.name)
    : overrideSeed
      ? exact(overrideSeed.name)
      : isGroup
        ? name.trim() === ""
          ? "@"
          : name.trim().toLowerCase()
        : relative(name, zone);
  const isApexProtected =
    !isGroup && finalName === "@" && (effectiveType === "SOA" || effectiveType === "NS");
  const isSingletonType =
    effectiveType === "CNAME" || effectiveType === "DNAME" || effectiveType === "SOA";
  const supportsAutoHints = effectiveType === "SVCB" || effectiveType === "HTTPS";
  const supportsSyncPtr = !isGroup && (effectiveType === "A" || effectiveType === "AAAA");
  const supportsWeights = effectiveType === "A" || effectiveType === "AAAA";
  const supportsDedicatedCert =
    !isGroup &&
    view === undefined &&
    zoneDns01Enabled &&
    CERT_ELIGIBLE_RECORD_TYPES.has(effectiveType) &&
    finalName !== undefined &&
    finalName !== "@" &&
    !finalName.startsWith("*");

  const toText = (): string => entriesText(place, entries);

  // What the form had when it opened. A new set starts with the usual values of its type.
  const untouched =
    start === null
      ? structured
        ? entriesText(place, [entry(effectiveType)])
        : ""
      : original.join("\n");
  const recordsTyped = (text ?? toText()).trim() !== untouched.trim();
  const fullMetaShown = isGroup || view === undefined;
  const metaTyped =
    (fullMetaShown &&
      (disabled !== initialDisabled ||
        comment !== initialComment ||
        expiresAt !== initialExpiresAt ||
        autoHints !== initialAutoHints ||
        syncPtr !== initialSyncPtr ||
        weightsText !== initialWeights ||
        autoCertificate !== initialAutoCertificate ||
        (autoCertificate &&
          (certKeyId !== initialCertKeyId || certProfile !== initialCertProfile)))) ||
    (!isGroup && overrideGroups !== initialOverrideGroups) ||
    (isGroup && !isSingletonType && merge !== initialMerge);
  const otherTyped =
    name !== "" || customType !== "" || ttl !== String(start?.ttl ?? 3600) || metaTyped;
  const losesOn = useCallback(
    ({ search }: { pathname: string; search: string }) =>
      !isGroup && (new URLSearchParams(search).get("view") ?? "").trim() !== (view ?? ""),
    [isGroup, view],
  );
  const { guard } = useUnsaved(
    !recordsTyped && !otherTyped
      ? undefined
      : draft
        ? `What you typed for ${plain(draft.name)} ${draft.type}`
        : overrideSeed
          ? `Local override for ${plain(overrideSeed.name)} ${overrideSeed.type}`
          : "The new record set",
    undefined,
    { losesOn },
  );
  const { ask } = useUnsavedRegistry();
  const close = () => {
    guard(onClose);
  };

  const changeType = (next: string) => {
    const change = () => {
      setType(next);
      setCustomType("");
      const nextStructured = next !== CUSTOM_TYPE && hasStructuredForm(next);
      setEntries([entry(next === CUSTOM_TYPE ? "" : next)]);
      setText(nextStructured ? undefined : "");
      setProblems({});
    };
    // The fields of a type do not fit another one.
    if (recordsTyped) {
      ask([`The ${effectiveType || "record"} records you typed`], change);
    } else {
      change();
    }
  };

  /** Reads the text form. Reports the first line that does not fit the type. */
  const readText = (source: string, forFields = false): Entry[] | string => {
    const lines = source.split("\n").filter((l) => l.trim() !== "");
    if (lines.length === 0) return "Enter at least one record.";
    if (definition.single && lines.length > 1) {
      return `${effectiveType} allows only one record.`;
    }
    const read = lines.map((line) => entry(effectiveType, line.trim()));
    for (const [i, e] of read.entries()) {
      if (e.source !== undefined && isGenericRData(e.source)) {
        if (forFields) {
          return `Record ${String(i + 1)}: RFC 3597 \\# records can only be edited as text.`;
        }
        e.raw = true;
        continue;
      }
      if (effectiveType === "TXT" && !forFields) {
        if (e.source !== undefined && stored.records.has(e.source)) {
          e.raw = true;
          continue;
        }
        const normalized = normalizeTxtRecord(e.source ?? "");
        if (normalized === undefined) {
          return `Record ${String(i + 1)}: enter valid TXT strings (at most 255 bytes each).`;
        }
        e.source = normalized;
        e.raw = true;
        continue;
      }
      const problem =
        parseRecord(effectiveType, e.source ?? "") === undefined
          ? "it is incomplete."
          : Object.values(checkValues(effectiveType, e.values, zone, untouchedOf(place, e)))[0];
      if (problem !== undefined) return `Record ${String(i + 1)}: ${problem}`;
    }
    return read;
  };

  const switchMode = (asText: boolean) => {
    if (!structured) return;
    if (asText) {
      setText(toText());
      setProblems({});
      return;
    }
    const read = text?.trim() ? readText(text, true) : [entry(effectiveType)];
    if (typeof read === "string") setProblems({ text: read });
    else {
      setEntries(read);
      setText(undefined);
      setProblems({});
    }
  };

  const apply = () => {
    const found: Record<string, string> = {};
    if (!lockedIdentity && type === CUSTOM_TYPE) {
      const badType = customTypeError(customType, view !== undefined);
      if (badType !== undefined) found.customType = badType;
    }
    if (!lockedIdentity) {
      const bad = isGroup
        ? finalName === "@"
          ? undefined
          : finalName?.endsWith(".")
            ? "Enter a relative owner name without a final dot, or @ for the zone apex."
            : nameError(finalName ?? "", { wildcard: true })
        : finalName === undefined
          ? `This name is outside ${zone}.`
          : finalName === "@"
            ? undefined
            : nameErrorIn(zone, finalName, { wildcard: true });
      if (bad !== undefined) found.name = bad;
      else if (
        found.customType === undefined &&
        effectiveType !== "" &&
        isTaken(draftKey({ name: finalName ?? "", type: effectiveType }))
      ) {
        found.name = `${finalName ?? ""} already has ${effectiveType} records. Edit that set instead.`;
      }
    }
    if (
      found.customType === undefined &&
      !isGroup &&
      view !== undefined &&
      viewForbiddenTypes.has(effectiveType)
    ) {
      found.records = `${effectiveType} cannot be overridden in a view.`;
    }
    const badTtl = ttlError(ttl);
    if (badTtl !== undefined) found.ttl = badTtl;
    let current = entries;
    if (!structured || text !== undefined) {
      const read = readText(text ?? "");
      if (typeof read === "string") found.text = read;
      else current = read;
    } else {
      for (const e of entries) {
        for (const [key, problem] of Object.entries(
          checkValues(effectiveType, e.values, zone, untouchedOf(place, e)),
        )) {
          found[`${String(e.id)}.${key}`] = problem;
        }
      }
    }
    // Typed names may be relative; in a zone they become full names, in a group they stay relative.
    const records = current.map((e) => entryText(place, e));
    if (Object.keys(found).length === 0 && new Set(records).size !== records.length) {
      found.records = "The same record appears twice.";
    }
    const targetBase = conflict ? conflict.current : (draft?.base ?? null);
    let parsedWeights: number[] | null | undefined;
    if (fullMetaShown) {
      const trimmedExp = expiresAt.trim();
      if (
        trimmedExp !== "" &&
        (trimmedExp.length > 40 ||
          !trimmedExp.endsWith("Z") ||
          !isInstant(trimmedExp) ||
          /^0001-01-01T00:00:00(\.0+)?Z$/.test(trimmedExp))
      ) {
        found.expiresAt = "Must be an RFC 3339 UTC timestamp, e.g. 2027-01-01T00:00:00Z.";
      }
      if (supportsWeights) {
        const trimmedW = weightsText.trim();
        const baseHasWeights = (targetBase?.weights?.length ?? 0) > 0;
        if (trimmedW === "") {
          if (baseHasWeights) parsedWeights = null;
        } else {
          const parts = trimmedW.split(",").map((p) => p.trim());
          const nums = parts.map((p) => (/^\d+$/.test(p) ? Number(p) : NaN));
          if (nums.some((n) => !Number.isInteger(n) || n < 1 || n > 4294967295)) {
            found.weights = "Enter comma-separated whole numbers from 1 to 4294967295.";
          } else if (nums.length !== records.length) {
            found.weights = `Provide one weight per record (${String(records.length)} required).`;
          } else {
            parsedWeights = nums;
          }
        }
      }
    }
    setProblems(found);
    if (Object.keys(found).length > 0 || finalName === undefined) return;
    let nextMeta: DraftMeta | undefined;
    const m: DraftMeta = {};
    if (fullMetaShown) {
      if (!isApexProtected && disabled !== Boolean(targetBase?.disabled)) m.disabled = disabled;
      const baseComment = targetBase?.comment === undefined ? "" : exact(targetBase.comment);
      if (comment !== baseComment) m.comment = comment;
      const trimmedExp = expiresAt.trim();
      const nextExp = trimmedExp === "" ? null : trimmedExp;
      if (nextExp !== (targetBase?.expires_at ?? null)) m.expires_at = nextExp;
      if (supportsAutoHints && autoHints !== Boolean(targetBase?.auto_hints)) {
        m.auto_hints = autoHints;
      }
      if (supportsDedicatedCert) {
        if (autoCertificate !== Boolean(targetBase?.auto_certificate)) {
          m.auto_certificate = autoCertificate;
        }
        if (autoCertificate) {
          const trimmedKeyId = certKeyId.trim();
          if (trimmedKeyId !== (targetBase?.certificate_key_id ?? "")) {
            m.certificate_key_id = trimmedKeyId;
          }
          const trimmedProfile = certProfile.trim();
          if (trimmedProfile !== (targetBase?.certificate_profile ?? "")) {
            m.certificate_profile = trimmedProfile;
          }
        }
      }
      if (supportsSyncPtr && syncPtr) m.sync_ptr = true;
      if (supportsWeights && parsedWeights !== undefined) {
        const baseW = targetBase?.weights ?? null;
        const weightsSame =
          parsedWeights === null
            ? baseW === null || baseW.length === 0
            : baseW !== null &&
              baseW.length === parsedWeights.length &&
              baseW.every((w, i) => w === parsedWeights[i]);
        const recordsDiffer =
          targetBase?.records.length !== records.length ||
          targetBase.records.some((r, i) => exact(r) !== records[i]);
        if (!weightsSame || (parsedWeights !== null && recordsDiffer)) {
          m.weights = parsedWeights;
        }
      }
    }
    if (!isGroup && overrideGroups !== Boolean(targetBase?.override_groups)) {
      m.override_groups = overrideGroups;
    }
    if (isGroup) {
      const nextMerge = isSingletonType ? false : merge;
      if (nextMerge !== Boolean(targetBase?.merge)) m.merge = nextMerge;
    }
    if (Object.keys(m).length > 0) nextMeta = m;
    onApply({
      name: untrusted(finalName),
      type: effectiveType,
      base: targetBase,
      value: { ttl: Number(ttl), records: records.map(untrusted) },
      ...(nextMeta !== undefined ? { meta: nextMeta } : {}),
    });
  };

  const problemCount = Object.keys(problems).length;
  return (
    <Dialog
      title={
        draft ? (
          <>
            Edit <Data value={draft.name} /> {draft.type}
          </>
        ) : overrideSeed ? (
          <>
            Override <Data value={overrideSeed.name} /> {overrideSeed.type} locally
          </>
        ) : (
          "New record set"
        )
      }
      onClose={close}
      wide
    >
      <form
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          if (canEdit) apply();
        }}
      >
        {!canEdit && <OnlyReads what="this" />}
        {overrideSeed !== undefined && (
          <Notice tone="info" title="Creating a local override">
            <p>
              Saving this creates a direct{" "}
              <code>
                <Data value={overrideSeed.name} /> {overrideSeed.type}
              </code>{" "}
              record set on this {view !== undefined ? "view" : "zone"}
              {overrideSeed.sourceGroup !== undefined ? (
                <>
                  , overriding the record inherited from group{" "}
                  <code>
                    <Data value={overrideSeed.sourceGroup} />
                  </code>
                </>
              ) : overrideSeed.fromDefaultView ? (
                <>, overriding the record inherited from the Default view</>
              ) : overrideSeed.fromGenerate ? (
                <>, overriding the dynamic answer synthesized by $GENERATE / Auto-PTR</>
              ) : null}
              .
            </p>
          </Notice>
        )}
        {mergedFrom !== undefined && mergedFrom.length > 0 && (
          <Notice tone="info" title="Merged group records are managed separately">
            <p>
              The values below are only the direct records stored on this{" "}
              {view !== undefined ? "view" : "zone"}. Additional records merged from{" "}
              <DataList values={mergedFrom} /> are managed in those record groups and are not
              duplicated here unless you check <strong>Override groups</strong> to block merging.
            </p>
          </Notice>
        )}
        {view !== undefined && (
          <p className="muted">
            In view{" "}
            <code>
              <Data value={view} />
            </code>
          </p>
        )}
        {conflict && <ConflictNotice current={conflict.current} />}
        {problemCount > 0 && (
          <Notice tone="danger" alert>
            <p>
              {problemCount === 1 ? "One field needs" : `${String(problemCount)} fields need`} your
              attention.
            </p>
          </Notice>
        )}
        <div className="form-grid">
          {!lockedIdentity && (
            <>
              <TextField
                code
                autoFocus
                label="Name"
                placeholder={isGroup ? "www, @, *, or _dmarc" : "www"}
                value={name}
                onChange={setName}
                error={problems.name}
                hint={
                  isGroup
                    ? "Relative to each linked zone (@ for apex, www, *, _dmarc)."
                    : finalName === undefined
                      ? `Outside ${zone}.`
                      : `Full name: ${absolute(finalName, zone)}`
                }
              />
              <SelectField
                label="Type"
                value={type}
                onChange={changeType}
                options={[
                  ...allRecordTypes
                    .filter(
                      (t) =>
                        t.type !== "SOA" &&
                        (isGroup || view === undefined || !viewForbiddenTypes.has(t.type)),
                    )
                    .map((t) => ({ value: t.type, label: `${t.type} · ${t.description}` })),
                  { value: CUSTOM_TYPE, label: "Other (TYPEnnn) · Generic RFC 3597 type" },
                ]}
              />
              {type === CUSTOM_TYPE && (
                <TextField
                  code
                  label="Custom type"
                  placeholder="TYPE65280"
                  value={customType}
                  onChange={setCustomType}
                  error={problems.customType}
                  hint="RFC 3597 generic type (TYPE1–TYPE65534) or active RFC type name."
                />
              )}
            </>
          )}
          <TextField
            code
            label="TTL"
            inputMode="numeric"
            autoFocus={lockedIdentity}
            value={ttl}
            onChange={setTtl}
            error={problems.ttl}
            hint={ttlError(ttl) === undefined ? `Seconds: ${describeTtl(Number(ttl))}` : "Seconds"}
          />
        </div>
        {isGroup && finalName === "@" && effectiveType === "NS" && !groupMode.allowApexNS && (
          <Notice tone="warning" title="Apex NS protection is active">
            <p>
              This group does not allow <code>@ NS</code> records. Enable{" "}
              <strong>Allow apex NS</strong> in group Settings first, or save to see the server
              validation error.
            </p>
          </Notice>
        )}

        <div className="records-head">
          <h3>{definition.single ? "Record" : "Records"}</h3>
          {structured && (
            <Checkbox
              label="Edit as text"
              checked={text !== undefined}
              onChange={(checked) => {
                switchMode(checked);
              }}
            />
          )}
        </div>
        {isGroup && (
          <p className="field-hint">
            Relative DNS names without a trailing dot (such as <code>mail</code> or <code>@</code>)
            resolve per linked zone. Text values support <code>{"{{zone}}"}</code> (e.g.{" "}
            <code>example.com</code>) and <code>{"{{zone_fqdn}}"}</code> (e.g.{" "}
            <code>example.com.</code>); escape literally as <code>{"\\{{zone}}"}</code>.
          </p>
        )}
        {!structured || text !== undefined ? (
          <TextAreaField
            label="One record per line"
            rows={Math.min(12, Math.max(4, (text ?? "").split("\n").length + 1))}
            value={text ?? ""}
            onChange={setText}
            error={problems.text}
            hint="In the form of a zone file (RFC 1035 / RFC 3597), without name, TTL and type."
          />
        ) : (
          <>
            {entries.map((e, i) => (
              <fieldset key={e.id} className="record">
                <legend className={entries.length === 1 ? "sr-only" : undefined}>
                  Record {i + 1}
                </legend>
                <div className="form-grid">
                  {definition.fields.map((field) => (
                    <RecordField
                      key={field.key}
                      field={field}
                      zone={zone}
                      value={e.values[field.key] ?? ""}
                      untouched={untouchedOf(place, e)[field.key]}
                      error={problems[`${String(e.id)}.${field.key}`]}
                      onChange={(value) => {
                        setEntries(
                          entries.map((other) =>
                            other === e
                              ? { ...e, values: { ...e.values, [field.key]: value } }
                              : other,
                          ),
                        );
                      }}
                    />
                  ))}
                </div>
                {entries.length > 1 && (
                  <Button
                    small
                    aria-label={`Remove record ${String(i + 1)}`}
                    onPress={() => {
                      setEntries(entries.filter((other) => other !== e));
                    }}
                  >
                    Remove
                  </Button>
                )}
              </fieldset>
            ))}
            {!definition.single && (
              <Button
                small
                onPress={() => {
                  setEntries([...entries, entry(type)]);
                }}
              >
                Add another record
              </Button>
            )}
          </>
        )}
        {problems.records !== undefined && <p className="field-error">{problems.records}</p>}
        <fieldset className="record">
          <legend>Options and metadata</legend>
          <div className="form-grid">
            {isGroup && (
              <Checkbox
                label="Merge with higher-precedence records"
                checked={!isSingletonType && merge}
                disabled={isSingletonType}
                hint={
                  isSingletonType
                    ? "Merge is not supported on singleton record types (CNAME, DNAME, SOA)."
                    : "Combine and deduplicate these records with higher-precedence groups and direct zone records."
                }
                onChange={setMerge}
              />
            )}
            {!isGroup && (
              <Checkbox
                label="Override groups (block group merge)"
                checked={overrideGroups}
                hint="Suppress lower-precedence record group sets for this name and type even when merge is enabled."
                onChange={setOverrideGroups}
              />
            )}
            {fullMetaShown && (
              <>
                {!isApexProtected && (
                  <Checkbox
                    label={
                      isGroup
                        ? "Disable this record set (exclude from linked zones)"
                        : "Disable this record set (exclude from DNS, DNSSEC and AXFR)"
                    }
                    checked={disabled}
                    onChange={setDisabled}
                  />
                )}
                <TextField
                  label="Comment"
                  placeholder="Optional note for operators"
                  value={comment}
                  onChange={setComment}
                />
                <TextField
                  code
                  label="Expires at (UTC)"
                  placeholder="2027-01-01T00:00:00Z"
                  value={expiresAt}
                  onChange={setExpiresAt}
                  error={problems.expiresAt}
                  hint="Optional RFC 3339 instant after which the server removes this record set automatically."
                />
                {supportsWeights && (
                  <TextField
                    code
                    label="Weighted Round Robin weights"
                    placeholder="70, 30"
                    value={weightsText}
                    onChange={setWeightsText}
                    error={problems.weights}
                    hint="Optional comma-separated positive weights, one per record."
                  />
                )}
                {supportsAutoHints && (
                  <Checkbox
                    label="Auto-maintain ipv4hint/ipv6hint from A/AAAA records"
                    checked={autoHints}
                    onChange={setAutoHints}
                  />
                )}
                {supportsSyncPtr && (
                  <Checkbox
                    label="Synchronize matching PTR records in hosted reverse zones"
                    checked={syncPtr}
                    onChange={setSyncPtr}
                  />
                )}
                {supportsDedicatedCert && (
                  <>
                    <Checkbox
                      label="Dedicated TLS certificate"
                      hint="Automatically issue and renew an ACME DNS-01 TLS certificate for this record's FQDN."
                      checked={autoCertificate}
                      onChange={setAutoCertificate}
                    />
                    {autoCertificate && (
                      <>
                        <TextField
                          code
                          label="Certificate key ID (optional)"
                          placeholder="default"
                          hint="Optional managed key ID in this zone. Leave empty to use or create a key automatically."
                          value={certKeyId}
                          onChange={setCertKeyId}
                        />
                        <TextField
                          code
                          label="Certificate ACME profile (optional)"
                          placeholder="letsencrypt"
                          hint="Optional named ACME profile. Leave empty to use the server default."
                          value={certProfile}
                          onChange={setCertProfile}
                        />
                      </>
                    )}
                  </>
                )}
              </>
            )}
          </div>
        </fieldset>
        <div className="dialog-actions">
          {canEdit && (
            <p className="muted">Nothing is published until you save the pending changes.</p>
          )}
          <Button onPress={close}>{canEdit ? "Cancel" : "Close"}</Button>
          {canEdit && (
            <Button type="submit" look="primary">
              Add to pending changes
            </Button>
          )}
        </div>
      </form>
    </Dialog>
  );
}

function ConflictNotice({ current }: { current: RRset | null }) {
  return (
    <Notice tone="warning" title="This record set changed after you read it">
      <p>
        {current === null ? (
          "It was deleted."
        ) : (
          <>
            Current value on the server
            {current.updated_by !== null && (
              <>
                , saved by <Data value={current.updated_by} />
              </>
            )}
            :
          </>
        )}
      </p>
      {current !== null && (
        <>
          <Value value={current} />
          <MetadataSummary meta={current} />
        </>
      )}
      <p>Your text is below, as you typed it. Applying it replaces the current value.</p>
    </Notice>
  );
}

interface RecordFieldProps {
  field: Field;
  zone: string;
  value: string;
  /** Its text in the stored record, while nobody touches it. */
  untouched: string | undefined;
  error: string | undefined;
  onChange: (value: string) => void;
}

function RecordField({ field, zone, value, untouched, error, onChange }: RecordFieldProps) {
  const { label, hint, kind } = field;
  const common = { label, value, error, onChange };
  if (kind === "select") {
    return <SelectField {...common} hint={hint} options={field.options ?? []} />;
  }
  if (kind === "long") return <TextAreaField {...common} hint={hint} rows={3} />;
  if (kind === "name") {
    return <TextField code {...common} hint={nameHint(value, zone) ?? hint} />;
  }
  if (kind === "mailbox") {
    return <TextField code {...common} hint={contactHint(value, zone, untouched) ?? hint} />;
  }
  return (
    <TextField
      code
      {...common}
      hint={hint}
      readOnly={field.readOnly}
      {...(kind === "number" ? { inputMode: "numeric" as const } : {})}
    />
  );
}

/** Shows the name that the record has for an address. */
function contactHint(value: string, zone: string, stored?: string): string | undefined {
  if (!value.includes("@")) return nameHint(value, zone);
  const name = stored ?? contactPreview(value, zone);
  return name === undefined ? undefined : `In the record: ${name}`;
}

/** Shows where a name without the final dot really points, a common cause of mistakes. */
function nameHint(value: string, zone: string): string | undefined {
  const name = value.trim();
  if (name === "" || name.endsWith(".")) return undefined;
  if (zone === "") {
    return "Without a final dot it resolves relative to each linked zone. Add a final dot for an absolute name.";
  }
  const full = absolute(name, zone);
  return name.includes(".")
    ? `Without a final dot it means "${full}". Add the dot if it is already the full name.`
    : `Means ${full}`;
}
