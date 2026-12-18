import { useCallback, useMemo, useState } from "react";
import type { Conflict, RRset } from "../../api/types";
import { contactPreview } from "../../dns/mailbox";
import { absolute, nameErrorIn, relative } from "../../dns/names";
import {
  checkValues,
  describeTtl,
  emptyValues,
  formatRecord,
  parseRecord,
  readStored,
  recordType,
  recordTypes,
  ttlError,
  untouchedFields,
  viewForbiddenTypes,
  type Field,
  type Stored,
  type Values,
} from "../../dns/records";
import { Button } from "../../ui/Button";
import { Data } from "../../ui/Data";
import { Dialog } from "../../ui/Dialog";
import { Value } from "../../ui/Diff";
import { Notice } from "../../ui/Notice";
import { Checkbox, SelectField, TextAreaField, TextField } from "../../ui/fields";
import { useUnsaved, useUnsavedRegistry } from "../../ui/unsaved";
import { exact, plain, untrusted, type Untrusted } from "../../untrusted";
import { draftKey, type Draft } from "./drafts";
import { OnlyReads } from "./OnlyReads";

interface RecordDialogProps {
  zoneName: Untrusted;
  /** Named view being edited, or undefined for the default view. */
  view?: string | undefined;
  /** The set to edit, with the value typed so far; undefined for a new one. */
  draft?: Draft | undefined;
  /** The set was changed by somebody else after it was read. */
  conflict?: Conflict | undefined;
  /** Whether the account changes the zone: its role may be another one since the form opened. */
  canEdit: boolean;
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
  const untouched = untouchedOf(place, e);
  const whole = Object.keys(e.values).every((key) => untouched[key] !== undefined);
  return whole && e.source !== undefined && stored.records.has(e.source)
    ? e.source
    : formatRecord(type, e.values, zone, untouched);
}

/** Text of every entry that has something in it, one per line. */
function entriesText(place: Place, entries: Entry[]): string {
  return entries
    .filter((e) => Object.values(e.values).some((v) => v !== ""))
    .map((e) => entryText(place, e))
    .join("\n");
}

/** Form to create or change a record set, by fields or as text. */
export function RecordDialog({
  zoneName,
  view,
  draft,
  conflict,
  canEdit,
  isTaken,
  onApply,
  onClose,
}: RecordDialogProps) {
  // The fields and the rules of DNS need strings. What is shown goes through the fields, which
  // draw every string with its marks.
  const zone = exact(zoneName);
  const start = draft?.value ?? draft?.base ?? null;
  const [name, setName] = useState("");
  const [type, setType] = useState(draft?.type ?? "A");
  const [ttl, setTtl] = useState(String(start?.ttl ?? 3600));
  // The form shows what the set had when it opened, whatever happens to it meanwhile.
  const [original] = useState(() => (start?.records ?? []).map((r) => exact(r)));
  const stored = useMemo(() => readStored(type, draft ? original : []), [type, draft, original]);
  const [entries, setEntries] = useState<Entry[]>(() =>
    start === null ? [entry("A")] : original.map((r) => entry(type, r)),
  );
  const [text, setText] = useState<string>();
  const [problems, setProblems] = useState<Record<string, string>>({});

  const definition = recordType(type);
  const place: Place = { type, zone, stored };
  const finalName = draft ? exact(draft.name) : relative(name, zone);

  const toText = (): string => entriesText(place, entries);

  // What the form had when it opened. A new set starts with the usual values of its type.
  const untouched = start === null ? entriesText(place, [entry(type)]) : original.join("\n");
  const recordsTyped = (text ?? toText()).trim() !== untouched.trim();
  const otherTyped = name !== "" || ttl !== String(start?.ttl ?? 3600);
  const losesOn = useCallback(
    ({ search }: { pathname: string; search: string }) =>
      (new URLSearchParams(search).get("view") ?? "").trim() !== (view ?? ""),
    [view],
  );
  const { guard } = useUnsaved(
    !recordsTyped && !otherTyped
      ? undefined
      : draft
        ? `What you typed for ${plain(draft.name)} ${draft.type}`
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
      setEntries([entry(next)]);
      setText(undefined);
      setProblems({});
    };
    // The fields of a type do not fit another one.
    if (recordsTyped) ask([`The ${type} records you typed`], change);
    else change();
  };

  /** Reads the text form. Reports the first line that does not fit the type. */
  const readText = (source: string): Entry[] | string => {
    const lines = source.split("\n").filter((l) => l.trim() !== "");
    if (lines.length === 0) return "Enter at least one record.";
    const read = lines.map((line) => entry(type, line.trim()));
    for (const [i, e] of read.entries()) {
      const problem =
        parseRecord(type, e.source ?? "") === undefined
          ? "it is incomplete."
          : Object.values(checkValues(type, e.values, zone, untouchedOf(place, e)))[0];
      if (problem !== undefined) return `Record ${String(i + 1)}: ${problem}`;
    }
    return read;
  };

  const switchMode = (asText: boolean) => {
    if (asText) {
      setText(toText());
      setProblems({});
      return;
    }
    const read = text?.trim() ? readText(text) : [entry(type)];
    if (typeof read === "string") setProblems({ text: read });
    else {
      setEntries(read);
      setText(undefined);
      setProblems({});
    }
  };

  const apply = () => {
    const found: Record<string, string> = {};
    if (!draft) {
      const bad =
        finalName === undefined
          ? `This name is outside ${zone}.`
          : finalName === "@"
            ? undefined
            : nameErrorIn(zone, finalName, { wildcard: true });
      if (bad !== undefined) found.name = bad;
      else if (isTaken(draftKey({ name: finalName ?? "", type }))) {
        found.name = `${finalName ?? ""} already has ${type} records. Edit that set instead.`;
      }
    }
    if (view !== undefined && viewForbiddenTypes.has(type)) {
      found.records = `${type} cannot be overridden in a view.`;
    }
    const badTtl = ttlError(ttl);
    if (badTtl !== undefined) found.ttl = badTtl;
    let current = entries;
    if (text !== undefined) {
      const read = readText(text);
      if (typeof read === "string") found.text = read;
      else current = read;
    } else {
      for (const e of entries) {
        for (const [key, problem] of Object.entries(
          checkValues(type, e.values, zone, untouchedOf(place, e)),
        )) {
          found[`${String(e.id)}.${key}`] = problem;
        }
      }
    }
    // Typed names may be relative; what is stored is always the full name.
    const records = current.map((e) => entryText(place, e));
    if (Object.keys(found).length === 0 && new Set(records).size !== records.length) {
      found.records = "The same record appears twice.";
    }
    setProblems(found);
    if (Object.keys(found).length > 0 || finalName === undefined) return;
    onApply({
      name: untrusted(finalName),
      type,
      base: conflict ? conflict.current : (draft?.base ?? null),
      value: { ttl: Number(ttl), records: records.map(untrusted) },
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
          {!draft && (
            <>
              <TextField
                code
                autoFocus
                label="Name"
                placeholder="www"
                value={name}
                onChange={setName}
                error={problems.name}
                hint={
                  finalName === undefined
                    ? `Outside ${zone}.`
                    : `Full name: ${absolute(finalName, zone)}`
                }
              />
              <SelectField
                label="Type"
                value={type}
                onChange={changeType}
                options={recordTypes
                  .filter(
                    (t) =>
                      t.type !== "SOA" && (view === undefined || !viewForbiddenTypes.has(t.type)),
                  )
                  .map((t) => ({ value: t.type, label: `${t.type} · ${t.description}` }))}
              />
            </>
          )}
          <TextField
            code
            label="TTL"
            inputMode="numeric"
            autoFocus={draft !== undefined}
            value={ttl}
            onChange={setTtl}
            error={problems.ttl}
            hint={ttlError(ttl) === undefined ? `Seconds: ${describeTtl(Number(ttl))}` : "Seconds"}
          />
        </div>

        <div className="records-head">
          <h3>{definition.single ? "Record" : "Records"}</h3>
          <Checkbox
            label="Edit as text"
            checked={text !== undefined}
            onChange={(checked) => {
              switchMode(checked);
            }}
          />
        </div>
        {text !== undefined ? (
          <TextAreaField
            label="One record per line"
            rows={Math.min(12, Math.max(4, text.split("\n").length + 1))}
            value={text}
            onChange={setText}
            error={problems.text}
            hint="In the form of a zone file, without name, TTL and type."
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
      {current !== null && <Value value={current} />}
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
  const full = absolute(name, zone);
  return name.includes(".")
    ? `Without a final dot it means "${full}". Add the dot if it is already the full name.`
    : `Means ${full}`;
}
