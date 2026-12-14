import { useState } from "react";
import { useSearchParams } from "react-router";
import { api, ApiError, mayBeDone } from "../../api/client";
import type { RRset } from "../../api/types";
import { displayName } from "../../dns/names";
import { describeTtl, recordTypes, ttlError } from "../../dns/records";
import { useAction } from "../../hooks/useAction";
import { useDebounced } from "../../hooks/useDebounced";
import { usePages } from "../../hooks/usePages";
import { PagesView } from "../../ui/Async";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Data } from "../../ui/Data";
import { Dialog } from "../../ui/Dialog";
import { Diff } from "../../ui/Diff";
import { Checkbox, SelectField, TextField } from "../../ui/fields";
import { followPending } from "../../layout/bars";
import { ServerState } from "../../layout/StatusBanner";
import { useNotify } from "../../ui/notifications";
import { useUnsaved } from "../../ui/unsaved";
import { Cell, HeaderCell, Row, Table } from "../../ui/Table";
import { keyOf, plain, raw, type Untrusted } from "../../untrusted";
import { useZone } from "./context";
import { draftKey, isThere, toChange, type Draft } from "./drafts";
import { RecordDialog } from "./RecordDialog";
import {
  ChangeBadge,
  openConflict,
  reactivated,
  ReviewDialog,
  type SaveFailure,
} from "./ReviewDialog";

/** Whether the API accepts deleting the set: a zone always keeps its SOA and NS records. */
function canDelete(set: { name: Untrusted; type: string }): boolean {
  return !(raw(set.name) === raw("@") && (set.type === "SOA" || set.type === "NS"));
}

/** Records of a zone, with filters. Changes wait on the screen and are saved as one batch. */
export function RecordsPage() {
  const { zone, reload, drafts, discardDrafts, canEdit } = useZone();
  const notify = useNotify();
  const [params, setParams] = useSearchParams();
  const name = params.get("name") ?? "";
  const type = params.get("type") ?? "";
  const inactive = params.get("inactive") === "true";
  const settledName = useDebounced(name.trim());
  const pages = usePages(
    `rrsets/${keyOf(zone.name)}/${type}/${String(inactive)}/${settledName}`,
    (cursor, signal) =>
      api.rrsets(zone.name, { name: settledName, type, inactive }, cursor, signal),
  );

  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  const [editing, setEditing] = useState<{ draft: Draft | undefined }>();
  const [reviewing, setReviewing] = useState(false);
  const [bulkTtl, setBulkTtl] = useState(false);
  const [failure, setFailure] = useState<SaveFailure>();

  const saved = (text: string) => {
    drafts.clear();
    drafts.setUnsure(false);
    setFailure(undefined);
    setReviewing(false);
    setSelected(new Set());
    notify(text);
    pages.reload();
    reload();
  };
  const save = useAction(async () => {
    const sent = drafts.list;
    const keys = sent.map(draftKey);
    const { unsure } = drafts;
    try {
      await api.saveBatch(zone.name, sent.map(toChange));
    } catch (error) {
      const conflicts = error instanceof ApiError ? (error.problem.conflicts ?? []) : [];
      // The versions say that the sets changed. The ones with the value that was sent before,
      // without an answer, are not in conflict with anybody: there is nothing left to save.
      const there = !unsure
        ? []
        : sent.filter((draft) => {
            const conflict = conflicts.find((c) => draftKey(c) === draftKey(draft));
            return conflict !== undefined && isThere(conflict.current, draft);
          });
      if (there.length > 0 && there.length === sent.length) {
        saved(there.length === 1 ? "The change was already saved." : "They were already saved.");
        return;
      }
      drafts.remove(...there.map(draftKey));
      setFailure({ error, keys, unsure, there: there.length });
      setReviewing(true);
      if (conflicts.length > 0) drafts.setUnsure(false);
      else if (mayBeDone(error)) {
        drafts.setUnsure(true);
        // The list behind the review shows what there is. The changes keep the version they had.
        pages.reload();
      }
      return;
    }
    saved(sent.length === 1 ? "1 change saved." : `${String(sent.length)} changes saved.`);
  });

  const setFilter = (key: string, value: string) => {
    setParams(
      (previous) => {
        const next = new URLSearchParams(previous);
        if (value === "") next.delete(key);
        else next.set(key, value);
        return next;
      },
      { replace: true },
    );
  };

  const draftOf = (set: RRset): Draft =>
    drafts.get(draftKey(set)) ?? {
      name: set.name,
      type: set.type,
      base: set,
      value: { ttl: set.ttl, records: set.records },
    };
  const remove = (set: RRset): Draft => ({
    name: set.name,
    type: set.type,
    base: drafts.get(draftKey(set))?.base ?? set,
    value: null,
  });

  const items = pages.items ?? [];
  const added = drafts.list.filter((d) => d.base === null);
  const chosen = items.filter((s) => selected.has(draftKey(s)));
  const filtered = settledName !== "" || type !== "" || inactive;
  const pending = drafts.list.length;

  return (
    <>
      <div className="toolbar">
        <div className="toolbar-filters" role="search" aria-label="Filter records">
          <TextField
            code
            type="search"
            label="Name"
            placeholder="Part of the name"
            value={name}
            onChange={(value) => {
              setFilter("name", value);
            }}
          />
          <SelectField
            label="Type"
            value={type}
            options={[
              { value: "", label: "All" },
              ...recordTypes.map((t) => ({ value: t.type, label: t.type })),
            ]}
            onChange={(value) => {
              setFilter("type", value);
            }}
          />
          {(zone.inactive > 0 || inactive) && (
            <Checkbox
              label={`Only inactive (${String(zone.inactive)})`}
              checked={inactive}
              onChange={(checked) => {
                setFilter("inactive", checked ? "true" : "");
              }}
            />
          )}
        </div>
        {canEdit && (
          <Button
            look="primary"
            onPress={() => {
              setEditing({ draft: undefined });
            }}
          >
            Add record set
          </Button>
        )}
      </div>

      {added.length > 0 && (
        <section aria-labelledby="new-sets">
          <h2 id="new-sets">New, not saved yet</h2>
          <Table label="New record sets" columns={["Name", "Type", "TTL", "Records", "Actions"]}>
            {added.map((draft) => (
              <Row key={draftKey(draft)} mark="new">
                <HeaderCell className="code">
                  <Data value={draft.name} />
                </HeaderCell>
                <Cell label="Type" className="code cell-short">
                  {draft.type}
                </Cell>
                <Cell label="TTL" className="code cell-short">
                  {draft.value?.ttl}
                </Cell>
                <Cell label="Records">
                  <RecordList records={draft.value?.records ?? []} />
                </Cell>
                <Cell className="cell-actions">
                  <Button
                    small
                    aria-label={`Edit ${plain(draft.name)} ${draft.type}`}
                    onPress={() => {
                      setEditing({ draft });
                    }}
                  >
                    Edit
                  </Button>
                  <Button
                    small
                    aria-label={`Undo the new ${plain(draft.name)} ${draft.type}`}
                    onPress={() => {
                      drafts.remove(draftKey(draft));
                    }}
                  >
                    Undo
                  </Button>
                </Cell>
              </Row>
            ))}
          </Table>
        </section>
      )}

      {chosen.length > 0 && (
        <div className="selection" role="group" aria-label="Selected record sets">
          <span role="status">{chosen.length} selected</span>
          <Button
            small
            onPress={() => {
              setBulkTtl(true);
            }}
          >
            Change TTL
          </Button>
          <Button
            small
            look="danger"
            onPress={() => {
              drafts.put(...chosen.filter(canDelete).map(remove));
              setSelected(new Set());
            }}
          >
            Delete
          </Button>
          <Button
            small
            look="quiet"
            onPress={() => {
              setSelected(new Set());
            }}
          >
            Clear selection
          </Button>
        </div>
      )}

      <PagesView
        what="records"
        pages={pages}
        empty={<p>{filtered ? "No record set matches this filter." : "No record sets."}</p>}
      >
        {(sets) => (
          <Table
            label="Record sets"
            columns={[
              ...(canEdit ? [{ label: "Select", hidden: true } as const] : []),
              "Name",
              "Type",
              "TTL",
              "Records",
              ...(canEdit ? ["Actions"] : []),
            ]}
          >
            {sets.map((set) => {
              const key = draftKey(set);
              const draft = drafts.get(key);
              const label = `${plain(set.name)} ${set.type}`;
              return (
                <Row
                  key={key}
                  mark={
                    draft ? (draft.value ? "changed" : "deleted") : set.active ? "" : "inactive"
                  }
                >
                  {canEdit && (
                    <Cell className="cell-check">
                      <input
                        type="checkbox"
                        aria-label={`Select ${label}`}
                        checked={selected.has(key)}
                        onChange={(e) => {
                          const next = new Set(selected);
                          if (e.target.checked) next.add(key);
                          else next.delete(key);
                          setSelected(next);
                        }}
                      />
                    </Cell>
                  )}
                  <HeaderCell className="code">
                    <span title={plain(displayName(set.name, zone.name))}>
                      <Data value={set.name} />
                    </span>
                  </HeaderCell>
                  <Cell label="Type" className="code cell-short">
                    {set.type}
                  </Cell>
                  <Cell label="TTL" className="code cell-short">
                    <span title={describeTtl(set.ttl)}>{draft?.value?.ttl ?? set.ttl}</span>
                  </Cell>
                  <Cell label="Records">
                    {draft?.value ? (
                      <Diff before={draft.base} after={draft.value} />
                    ) : (
                      <RecordList records={set.records} />
                    )}
                    {!set.active && (
                      <p className="row-note">
                        <Badge tone="warning">Inactive</Badge> Not answered:{" "}
                        {set.superseded_by.join(", ")} at this name was saved later, and a CNAME
                        cannot live with other types.
                      </p>
                    )}
                    {set.supersedes.length > 0 && !draft && (
                      <p className="row-note">
                        Keeps {set.supersedes.join(", ")} at this name inactive.
                      </p>
                    )}
                    {draft && (
                      <p className="row-note">
                        <ChangeBadge draft={draft} />
                        {reactivated(draft).length > 0 &&
                          ` Active again after it: ${reactivated(draft).join(", ")}.`}
                      </p>
                    )}
                  </Cell>
                  {canEdit && (
                    <Cell className="cell-actions">
                      {draft?.value !== null && (
                        <Button
                          small
                          aria-label={`Edit ${label}`}
                          onPress={() => {
                            setEditing({ draft: draftOf(set) });
                          }}
                        >
                          Edit
                        </Button>
                      )}
                      {draft ? (
                        <Button
                          small
                          aria-label={`Undo the change to ${label}`}
                          onPress={() => {
                            drafts.remove(key);
                          }}
                        >
                          Undo
                        </Button>
                      ) : (
                        canDelete(set) && (
                          <Button
                            small
                            aria-label={`Delete ${label}`}
                            onPress={() => {
                              drafts.put(remove(set));
                            }}
                          >
                            Delete
                          </Button>
                        )
                      )}
                    </Cell>
                  )}
                </Row>
              );
            })}
          </Table>
        )}
      </PagesView>

      {pending > 0 && (
        <section className="pending" aria-label="Pending changes">
          <ServerState />
          <div className="pending-bar" ref={followPending}>
            <p role="status">
              <strong>
                {pending === 1 ? "1 pending change" : `${String(pending)} pending changes`}
              </strong>
            </p>
            <div className="row">
              <Button look="quiet" onPress={discardDrafts}>
                Discard all
              </Button>
              <Button
                onPress={() => {
                  setReviewing(true);
                }}
              >
                Review
              </Button>
              <Button look="primary" isPending={save.pending} onPress={save.run}>
                {save.pending ? "Saving…" : "Save changes"}
              </Button>
            </div>
          </div>
        </section>
      )}

      {editing && (
        <RecordDialog
          zoneName={zone.name}
          draft={editing.draft}
          conflict={editing.draft && openConflict(failure, editing.draft)}
          isTaken={(key) => drafts.get(key) !== undefined || items.some((s) => draftKey(s) === key)}
          onApply={(draft) => {
            drafts.put(draft);
            setEditing(undefined);
          }}
          onClose={() => {
            setEditing(undefined);
          }}
        />
      )}
      {reviewing && !editing && (
        <ReviewDialog
          drafts={drafts}
          failure={failure}
          saving={save.pending}
          onEdit={(draft) => {
            setEditing({ draft });
          }}
          onSave={save.run}
          onClose={() => {
            setReviewing(false);
          }}
        />
      )}
      {bulkTtl && (
        <BulkTtlDialog
          count={chosen.length}
          onClose={() => {
            setBulkTtl(false);
          }}
          onApply={(ttl) => {
            drafts.put(
              ...chosen
                .map(draftOf)
                .flatMap((d) => (d.value ? [{ ...d, value: { ...d.value, ttl } }] : [])),
            );
            setSelected(new Set());
            setBulkTtl(false);
          }}
        />
      )}
    </>
  );
}

const shown = 6;

/** Records of a set, one per line. Long sets start folded. */
function RecordList({ records }: { records: Untrusted[] }) {
  const [all, setAll] = useState(false);
  const visible = all ? records : records.slice(0, shown);
  return (
    <>
      <ul className="code-list">
        {visible.map((record) => (
          <li key={keyOf(record)}>
            <Data value={record} />
          </li>
        ))}
      </ul>
      {records.length > shown && !all && (
        <Button
          small
          look="quiet"
          onPress={() => {
            setAll(true);
          }}
        >
          Show all {records.length}
        </Button>
      )}
    </>
  );
}

function BulkTtlDialog({
  count,
  onApply,
  onClose,
}: {
  count: number;
  onApply: (ttl: number) => void;
  onClose: () => void;
}) {
  const [ttl, setTtl] = useState("3600");
  const [problem, setProblem] = useState<string>();
  const { guard } = useUnsaved(ttl === "3600" ? undefined : "The new TTL");
  const close = () => {
    guard(onClose);
  };
  return (
    <Dialog title="Change TTL" onClose={close}>
      <form
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          const found = ttlError(ttl);
          setProblem(found);
          if (found === undefined) onApply(Number(ttl));
        }}
      >
        <TextField
          code
          autoFocus
          label={`New TTL of ${count === 1 ? "1 record set" : `${String(count)} record sets`}`}
          inputMode="numeric"
          value={ttl}
          onChange={setTtl}
          error={problem}
          hint={ttlError(ttl) === undefined ? `Seconds: ${describeTtl(Number(ttl))}` : "Seconds"}
        />
        <div className="dialog-actions">
          <Button onPress={close}>Cancel</Button>
          <Button type="submit" look="primary">
            Add to pending changes
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
