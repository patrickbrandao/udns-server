import { useState } from "react";
import type { Conflict, RRset } from "../../api/types";
import { contactError, contactName } from "../../dns/mailbox";
import { absolute, nameError, relative } from "../../dns/names";
import {
  checkValues,
  describeTtl,
  emptyValues,
  formatRecord,
  parseRecord,
  recordType,
  recordTypes,
  ttlError,
  type Field,
  type Values,
} from "../../dns/records";
import { Button } from "../../ui/Button";
import { Dialog } from "../../ui/Dialog";
import { Value } from "../../ui/Diff";
import { Notice } from "../../ui/Notice";
import { Checkbox, SelectField, TextAreaField, TextField } from "../../ui/fields";
import { useUnsaved, useUnsavedRegistry } from "../../ui/unsaved";
import { draftKey, type Draft } from "./drafts";

interface RecordDialogProps {
  zone: string;
  /** The set to edit, with the value typed so far; undefined for a new one. */
  draft?: Draft | undefined;
  /** The set was changed by somebody else after it was read. */
  conflict?: Conflict | undefined;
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

/** Text of an entry. One that says the same as its source keeps the source as it was. */
function entryText(type: string, { values, source }: Entry, zone: string): string {
  const original = source === undefined ? undefined : parseRecord(type, source);
  const same =
    original !== undefined && Object.entries(values).every(([key, v]) => original[key] === v);
  return same && source !== undefined ? source : formatRecord(type, values, zone);
}

/** Text of every entry that has something in it, one per line. */
function entriesText(type: string, entries: Entry[], zone: string): string {
  return entries
    .filter((e) => Object.values(e.values).some((v) => v !== ""))
    .map((e) => entryText(type, e, zone))
    .join("\n");
}

/** Form to create or change a record set, by fields or as text. */
export function RecordDialog({
  zone,
  draft,
  conflict,
  isTaken,
  onApply,
  onClose,
}: RecordDialogProps) {
  const start = draft?.value ?? draft?.base ?? null;
  const [name, setName] = useState("");
  const [type, setType] = useState(draft?.type ?? "A");
  const [ttl, setTtl] = useState(String(start?.ttl ?? 3600));
  const [entries, setEntries] = useState<Entry[]>(() =>
    start === null ? [entry("A")] : start.records.map((r) => entry(type, r)),
  );
  const [text, setText] = useState<string>();
  const [problems, setProblems] = useState<Record<string, string>>({});

  const definition = recordType(type);
  const finalName = draft?.name ?? relative(name, zone);
  const title = draft ? `Edit ${draft.name} ${draft.type}` : "New record set";

  const toText = (): string => entriesText(type, entries, zone);

  // What the form had when it opened. A new set starts with the usual values of its type.
  const untouched =
    start === null ? entriesText(type, [entry(type)], zone) : start.records.join("\n");
  const recordsTyped = (text ?? toText()).trim() !== untouched.trim();
  const otherTyped = name !== "" || ttl !== String(start?.ttl ?? 3600);
  const { guard } = useUnsaved(
    !recordsTyped && !otherTyped
      ? undefined
      : draft
        ? `What you typed for ${draft.name} ${draft.type}`
        : "The new record set",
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
    for (const [i, line] of lines.entries()) {
      const values = parseRecord(type, line);
      const problem =
        values === undefined ? "it is incomplete." : Object.values(checkValues(type, values))[0];
      if (problem !== undefined) return `Record ${String(i + 1)}: ${problem}`;
    }
    return lines.map((line) => entry(type, line.trim()));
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
            : nameError(finalName, { wildcard: true });
      if (bad !== undefined) found.name = bad;
      else if (isTaken(draftKey({ name: finalName ?? "", type }))) {
        found.name = `${finalName ?? ""} already has ${type} records. Edit that set instead.`;
      }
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
        for (const [key, problem] of Object.entries(checkValues(type, e.values))) {
          found[`${String(e.id)}.${key}`] = problem;
        }
      }
    }
    const records = current.map((e) => {
      // Typed names may be relative; what is stored is always the full name.
      const source = e.source;
      return text !== undefined && source !== undefined
        ? formatRecord(type, parseRecord(type, source) ?? {}, zone)
        : entryText(type, e, zone);
    });
    if (Object.keys(found).length === 0 && new Set(records).size !== records.length) {
      found.records = "The same record appears twice.";
    }
    setProblems(found);
    if (Object.keys(found).length > 0 || finalName === undefined) return;
    onApply({
      name: finalName,
      type,
      base: conflict ? conflict.current : (draft?.base ?? null),
      value: { ttl: Number(ttl), records },
    });
  };

  const problemCount = Object.keys(problems).length;
  return (
    <Dialog title={title} onClose={close} wide>
      <form
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          apply();
        }}
      >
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
                  .filter((t) => t.type !== "SOA")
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
          <p className="muted">Nothing is published until you save the pending changes.</p>
          <Button onPress={close}>Cancel</Button>
          <Button type="submit" look="primary">
            Add to pending changes
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function ConflictNotice({ current }: { current: RRset | null }) {
  return (
    <Notice tone="warning" title="Somebody changed this record set after you read it">
      <p>
        {current === null
          ? "It was deleted."
          : `Current value on the server, saved by ${current.updated_by}:`}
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
  error: string | undefined;
  onChange: (value: string) => void;
}

function RecordField({ field, zone, value, error, onChange }: RecordFieldProps) {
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
    return <TextField code {...common} hint={contactHint(value, zone) ?? hint} />;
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
function contactHint(value: string, zone: string): string | undefined {
  if (!value.includes("@")) return nameHint(value, zone);
  return contactError(value) === undefined
    ? `In the record: ${contactName(value, zone)}`
    : undefined;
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
