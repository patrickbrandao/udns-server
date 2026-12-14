import { memo, useCallback, useState } from "react";
import { useSearchParams } from "react-router";
import { api, ApiError, mayBeDone } from "../../api/client";
import type { Conflict, RRset } from "../../api/types";
import { displayName } from "../../dns/names";
import { describeTtl, recordTypes, ttlError } from "../../dns/records";
import { useAction } from "../../hooks/useAction";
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
import { SearchField } from "../../ui/SearchField";
import { useUnsaved } from "../../ui/unsaved";
import { Cell, HeaderCell, Row, Table } from "../../ui/Table";
import { keyOf, plain, raw, type Untrusted } from "../../untrusted";
import { useZone } from "./context";
import { draftKey, isThere, setAfter, toChange, type Draft } from "./drafts";
import { RecordDialog } from "./RecordDialog";
import { ChangeBadge, openConflict, reactivated, ReviewDialog } from "./ReviewDialog";

/** Whether the API accepts deleting the set: a zone always keeps its SOA and NS records. */
function canDelete(set: { name: Untrusted; type: string }): boolean {
  return !(raw(set.name) === raw("@") && (set.type === "SOA" || set.type === "NS"));
}

/** Where the edition of a set starts. */
const unchanged = (set: RRset): Draft => ({
  name: set.name,
  type: set.type,
  base: set,
  value: { ttl: set.ttl, records: set.records },
});

const deletion = (set: RRset, draft: Draft | undefined): Draft => ({
  name: set.name,
  type: set.type,
  base: draft?.base ?? set,
  value: null,
});

/** Records of a zone, with filters. Changes wait on the screen and are saved as one batch. */
export function RecordsPage() {
  const { zone, reload, drafts, discardDrafts, canEdit } = useZone();
  const notify = useNotify();
  const [params, setParams] = useSearchParams();
  const name = (params.get("name") ?? "").trim();
  const type = params.get("type") ?? "";
  const inactive = params.get("inactive") === "true";
  const pages = usePages(
    `rrsets/${keyOf(zone.name)}/${type}/${String(inactive)}/${name}`,
    (cursor, signal) => api.rrsets(zone.name, { search: name, type, inactive }, cursor, signal),
  );

  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  const [editing, setEditing] = useState<{ draft: Draft | undefined }>();
  const [reviewing, setReviewing] = useState(false);
  const [bulkTtl, setBulkTtl] = useState(false);

  /** Ends a save. What was added while it was in progress was not sent, and stays. */
  const saved = (sent: Draft[], after: (draft: Draft) => RRset | null, text: string) => {
    const keys = sent.map(draftKey);
    drafts.settle(sent, after);
    setReviewing(false);
    setSelected((previous) => new Set([...previous].filter((key) => !keys.includes(key))));
    notify(text);
    pages.reload();
    reload();
  };
  const save = useAction(async () => {
    const sent = drafts.list;
    const keys = sent.map(draftKey);
    let result;
    try {
      result = await api.saveBatch(zone.name, sent.map(toChange));
    } catch (error) {
      const conflicts = error instanceof ApiError ? (error.problem.conflicts ?? []) : [];
      const conflictOf = (draft: Draft): Conflict | undefined =>
        conflicts.find((c) => draftKey(c) === draftKey(draft));
      const current = (draft: Draft) => conflictOf(draft)?.current ?? null;
      // The versions say that the sets changed. The ones with the value that was sent before,
      // without an answer, are not in conflict with anybody: there is nothing left to save.
      const there = sent.filter(
        (draft) =>
          drafts.unsure.has(draftKey(draft)) &&
          conflictOf(draft) !== undefined &&
          isThere(current(draft), draft),
      );
      if (there.length > 0 && there.length === sent.length) {
        const text =
          there.length === 1 ? "The change was already saved." : "They were already saved.";
        saved(sent, current, text);
        return;
      }
      if (there.length > 0) drafts.settle(there, current);
      const unsure = keys.some((key) => drafts.unsure.has(key));
      drafts.setFailure({ error, keys, unsure, there: there.length });
      setReviewing(true);
      if (conflicts.length > 0) {
        // A batch is saved whole: if one of them is there, so is what the answer has no room for.
        const rest = keys.filter((key) => !conflicts.some((c) => draftKey(c) === key));
        drafts.setUnsure(there.length > 0 ? rest.filter((key) => drafts.unsure.has(key)) : []);
      } else if (mayBeDone(error)) {
        drafts.setUnsure(keys);
        // The list behind the review shows what there is. The changes keep the version they had.
        pages.reload();
      }
      return;
    }
    const text = sent.length === 1 ? "1 change saved." : `${String(sent.length)} changes saved.`;
    saved(sent, (draft) => setAfter(draft, result), text);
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

  const { get, put, remove } = drafts;
  // The rows are drawn again only when something of them changes: there may be thousands.
  const select = useCallback((key: string, on: boolean) => {
    setSelected((previous) => {
      const next = new Set(previous);
      if (on) next.add(key);
      else next.delete(key);
      return next;
    });
  }, []);
  const edit = useCallback((draft: Draft) => {
    setEditing({ draft });
  }, []);

  const items = pages.items ?? [];
  const added = drafts.list.filter((d) => d.base === null);
  const chosen = items.filter((s) => selected.has(draftKey(s)));
  const filtered = name !== "" || type !== "" || inactive;
  const pending = drafts.list.length;

  return (
    <>
      <div className="toolbar">
        <div className="toolbar-filters" role="search" aria-label="Filter records">
          <SearchField code param="name" label="Name" placeholder="Part of the name" />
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
          {(zone.inactive_rrset_count > 0 || inactive) && (
            <Checkbox
              label={`Only inactive (${String(zone.inactive_rrset_count)})`}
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
              put(...chosen.filter(canDelete).map((set) => deletion(set, get(draftKey(set)))));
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
              return (
                <SetRow
                  key={key}
                  set={set}
                  zone={zone.name}
                  draft={get(key)}
                  selected={selected.has(key)}
                  canEdit={canEdit}
                  onSelect={select}
                  onEdit={edit}
                  onPut={put}
                  onUndo={remove}
                />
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
          conflict={editing.draft && openConflict(drafts.failure, editing.draft)}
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
            put(
              ...chosen
                .filter((set) => set.editable)
                .map((set) => get(draftKey(set)) ?? unchanged(set))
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

interface SetRowProps {
  set: RRset;
  zone: Untrusted;
  /** The change to it that was not saved yet. */
  draft: Draft | undefined;
  selected: boolean;
  canEdit: boolean;
  onSelect: (key: string, on: boolean) => void;
  onEdit: (draft: Draft) => void;
  onPut: (draft: Draft) => void;
  onUndo: (key: string) => void;
}

const SetRow = memo(function SetRow(props: SetRowProps) {
  const { set, zone, draft, selected, canEdit, onSelect, onEdit, onPut, onUndo } = props;
  const key = draftKey(set);
  const label = `${plain(set.name)} ${set.type}`;
  return (
    <Row mark={draft ? (draft.value ? "changed" : "deleted") : set.active ? "" : "inactive"}>
      {canEdit && (
        <Cell className="cell-check">
          <input
            type="checkbox"
            aria-label={`Select ${label}`}
            checked={selected}
            onChange={(e) => {
              onSelect(key, e.target.checked);
            }}
          />
        </Cell>
      )}
      <HeaderCell className="code">
        <span title={plain(displayName(set.name, zone))}>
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
            <Badge tone="warning">Inactive</Badge> {whyInactive(set)}
          </p>
        )}
        {set.supersedes.length > 0 && !draft && (
          <p className="row-note">Keeps {set.supersedes.join(", ")} at this name inactive.</p>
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
          {set.editable && draft?.value !== null && (
            <Button
              small
              aria-label={`Edit ${label}`}
              onPress={() => {
                onEdit(draft ?? unchanged(set));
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
                onUndo(key);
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
                  onPut(deletion(set, undefined));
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
});

function whyInactive({ inactive_reason, superseded_by }: RRset): string {
  return inactive_reason === "not_accepted"
    ? "Not answered: it came from a server of another version, and this one does not know how to use it."
    : `Not answered: ${superseded_by.join(", ")} at this name was saved later, and a CNAME cannot live with other types.`;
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
