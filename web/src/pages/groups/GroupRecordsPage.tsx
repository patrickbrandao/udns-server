import { memo, useCallback, useMemo, useState } from "react";
import { useSearchParams } from "react-router";
import { api, isStale, mayBeDone } from "../../api/client";
import type { RRset } from "../../api/types";
import { allRecordTypes, canonicalType, describeTtl } from "../../dns/records";
import { usePages } from "../../hooks/usePages";
import { followPending } from "../../layout/bars";
import { ServerState } from "../../layout/StatusBanner";
import { PagesView } from "../../ui/Async";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Data } from "../../ui/Data";
import { Diff } from "../../ui/Diff";
import { SelectField } from "../../ui/fields";
import { useNotify } from "../../ui/notifications";
import { SearchField } from "../../ui/SearchField";
import { Cell, HeaderCell, Row, Table } from "../../ui/Table";
import { Time } from "../../ui/Timestamp";
import { keyOf, plain, raw, type Untrusted } from "../../untrusted";
import {
  alreadyThere,
  draftKey,
  openConflict,
  setAfter,
  toGroupChange,
  type Draft,
} from "../zone/drafts";
import { RecordDialog } from "../zone/RecordDialog";
import { ChangeBadge, reactivated } from "../zone/ReviewDialog";
import { useRecordGroup } from "./context";
import { GroupReviewDialog } from "./GroupReviewDialog";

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

/** Relative record sets stored in a Record Group, with batch editing and dry-run impact preview. */
export function GroupRecordsPage() {
  const { group, reload, drafts, discardDrafts, canEdit } = useRecordGroup();
  const notify = useNotify();
  const [params, setParams] = useSearchParams();
  const [editing, setEditing] = useState<{ draft: Draft | undefined }>();
  const [reviewing, setReviewing] = useState(false);

  const search = (params.get("search") ?? "").trim();
  const type = canonicalType(params.get("type") ?? "");

  const pages = usePages(
    `group-rrsets/${group.name}/${type}/${search}`,
    (cursor, signal) => api.listGroupRRsets(group.name, { search, type }, cursor, signal),
    drafts.saves,
  );

  const shows = (set: RRset) =>
    (type === "" || set.type === type) &&
    (search === "" || keyOf(set.name).includes(keyOf(search.toLowerCase())));
  const items = pages.items && drafts.current(pages.items, pages.at, shows, !pages.hasMore);

  const ended = (text: string) => {
    setReviewing(false);
    notify(text);
    reload();
  };

  const runSave = async () => {
    const sent = drafts.list;
    if (sent.length === 0) return;
    const epoch = drafts.start(sent);
    if (epoch === null) return;
    let result;
    try {
      result = await api.applyGroupBatch(group.name, sent.map(toGroupChange));
    } catch (error) {
      if (!drafts.isCurrent(epoch)) return;
      const there = alreadyThere(sent, drafts.unsure, error).length;
      drafts.fail(sent, error, epoch);
      if (there === sent.length) {
        ended(there === 1 ? "The change was already saved." : "They were already saved.");
        return;
      }
      setReviewing(true);
      if (mayBeDone(error) || there > 0 || isStale(error)) {
        pages.reload();
        reload();
      }
      return;
    }
    if (!drafts.isCurrent(epoch)) return;
    drafts.settle(sent, (draft) => setAfter(draft, result), epoch);
    ended(sent.length === 1 ? "1 change saved." : `${String(sent.length)} changes saved.`);
  };

  const startSave = () => {
    if (drafts.list.some((draft) => openConflict(drafts.failure, draft) !== undefined)) {
      setReviewing(true);
    } else if (!drafts.saving) {
      void runSave();
    }
  };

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
  const edit = useCallback((draft: Draft) => {
    setEditing({ draft });
  }, []);

  const added = drafts.list.filter((d) => d.base === null);
  const filtered = search !== "" || type !== "";
  const pending = drafts.list.length;
  const pendingUndone = drafts.undone;

  const availableTypes = useMemo(() => {
    const base = allRecordTypes.filter((t) => t.type !== "SOA");
    const known = new Set(base.map((t) => t.type));
    const extras = new Set<string>();
    for (const set of items ?? []) {
      if (!known.has(set.type)) extras.add(set.type);
    }
    for (const draft of drafts.list) {
      if (!known.has(draft.type)) extras.add(draft.type);
    }
    if (type !== "" && !known.has(type)) extras.add(type);
    return [...base.map((t) => t.type), ...[...extras].sort()];
  }, [items, type, drafts.list]);

  return (
    <>
      <div className="toolbar">
        <div className="toolbar-filters" role="search" aria-label="Filter group records">
          <SearchField code param="search" label="Search" placeholder="Name, value, or comment" />
          <SelectField
            label="Type"
            value={type}
            options={[
              { value: "", label: "All" },
              ...availableTypes.map((t) => ({ value: t, label: t })),
            ]}
            onChange={(value) => {
              setFilter("type", value);
            }}
          />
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
        <section aria-labelledby="group-new-sets">
          <h2 id="group-new-sets">New, not saved yet</h2>
          <Table
            label="New group record sets"
            columns={["Name", "Type", "TTL", "Records", "Actions"]}
          >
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
                  {draft.value === null ? (
                    <ChangeBadge draft={draft} />
                  ) : (
                    <>
                      <GroupRecordList records={draft.value.records} />
                      {draft.meta?.merge === true && (
                        <p className="row-note">
                          <Badge tone="info">Merge</Badge> Combines with higher-precedence records.
                        </p>
                      )}
                      {draft.meta?.disabled === true && (
                        <p className="row-note">
                          <Badge tone="warning">Disabled</Badge> Excluded from linked zones.
                        </p>
                      )}
                      {draft.meta?.comment !== undefined && raw(draft.meta.comment) !== raw("") && (
                        <p className="row-note">
                          Comment: <Data value={draft.meta.comment} />
                        </p>
                      )}
                      {draft.meta?.weights !== undefined &&
                        draft.meta.weights !== null &&
                        draft.meta.weights.length > 0 && (
                          <p className="row-note">Weights: {draft.meta.weights.join(", ")}</p>
                        )}
                      {draft.meta?.expires_at !== undefined && draft.meta.expires_at !== null && (
                        <p className="row-note">
                          Expires at: <Time value={draft.meta.expires_at} />
                        </p>
                      )}
                      {draft.meta?.auto_hints === true && (
                        <p className="row-note">
                          <Badge tone="neutral">Auto hints</Badge>
                        </p>
                      )}
                    </>
                  )}
                </Cell>
                <Cell className="cell-actions">
                  {canEdit && draft.value !== null && (
                    <Button
                      small
                      aria-label={`Edit ${plain(draft.name)} ${draft.type}`}
                      onPress={() => {
                        setEditing({ draft });
                      }}
                    >
                      Edit
                    </Button>
                  )}
                  <Button
                    small
                    aria-label={`Undo the new ${plain(draft.name)} ${draft.type}`}
                    onPress={() => {
                      remove(draftKey(draft));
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

      <PagesView
        what="group records"
        pages={{ ...pages, items }}
        empty={
          <p>
            {filtered
              ? "No record set matches this filter."
              : "This record group has no record sets yet."}
          </p>
        }
      >
        {(sets) => (
          <Table
            label="Group record sets"
            columns={["Name", "Type", "TTL", "Records", ...(canEdit ? ["Actions"] : [])]}
          >
            {sets.map((set) => {
              const key = draftKey(set);
              return (
                <GroupSetRow
                  key={key}
                  set={set}
                  draft={get(key)}
                  canEdit={canEdit}
                  onEdit={edit}
                  onPut={put}
                  onUndo={remove}
                />
              );
            })}
          </Table>
        )}
      </PagesView>

      {(pending > 0 || pendingUndone > 0) && (
        <section className="pending" aria-label="Pending changes">
          <ServerState />
          <div className="pending-bar" ref={followPending}>
            <p role="status">
              <strong>
                {pending === 0
                  ? "Undone while it was being saved"
                  : pending === 1
                    ? "1 pending change"
                    : `${String(pending)} pending changes`}
              </strong>
              {!canEdit && " You can only read this group now: they cannot be saved."}
            </p>
            <div className="row">
              {pending > 0 && (
                <>
                  <Button look="quiet" onPress={discardDrafts}>
                    Discard all
                  </Button>
                  <Button
                    onPress={() => {
                      setReviewing(true);
                    }}
                  >
                    Preview impact
                  </Button>
                </>
              )}
              {(canEdit || drafts.saving) && (
                <Button look="primary" isPending={drafts.saving} onPress={startSave}>
                  {drafts.saving ? "Saving…" : "Save changes"}
                </Button>
              )}
            </div>
          </div>
        </section>
      )}

      {editing && (
        <RecordDialog
          zoneName={group.name}
          groupMode={{ allowApexNS: group.allow_apex_ns }}
          draft={editing.draft}
          canEdit={canEdit}
          conflict={editing.draft ? openConflict(drafts.failure, editing.draft) : undefined}
          isTaken={(key) =>
            get(key) !== undefined || (items ?? []).some((s) => draftKey(s) === key)
          }
          onApply={(draft) => {
            put(draft);
            setEditing(undefined);
          }}
          onClose={() => {
            setEditing(undefined);
          }}
        />
      )}
      {reviewing && !editing && (
        <GroupReviewDialog
          groupName={group.name}
          drafts={drafts}
          saving={drafts.saving}
          canEdit={canEdit}
          onEdit={(draft) => {
            setEditing({ draft });
          }}
          onSave={startSave}
          onConflict={(sent, error) => {
            drafts.fail(sent, error);
            pages.reload();
            reload();
          }}
          onClose={() => {
            setReviewing(false);
          }}
        />
      )}
    </>
  );
}

interface GroupSetRowProps {
  set: RRset;
  draft: Draft | undefined;
  canEdit: boolean;
  onEdit: (draft: Draft) => void;
  onPut: (draft: Draft) => void;
  onUndo: (key: string) => void;
}

const GroupSetRow = memo(function GroupSetRow({
  set,
  draft,
  canEdit,
  onEdit,
  onPut,
  onUndo,
}: GroupSetRowProps) {
  const key = draftKey(set);
  const label = `${plain(set.name)} ${set.type}`;
  const isMerge = draft?.meta?.merge ?? Boolean(set.merge);
  const isDisabled = draft?.meta?.disabled ?? Boolean(set.disabled);
  const isAutoHints = draft?.meta?.auto_hints ?? Boolean(set.auto_hints);
  const shownComment = draft?.meta?.comment ?? set.comment;
  const shownWeights = draft?.meta?.weights !== undefined ? draft.meta.weights : set.weights;
  const shownExpires =
    draft?.meta?.expires_at !== undefined ? draft.meta.expires_at : set.expires_at;

  return (
    <Row mark={draft ? (draft.value ? "changed" : "deleted") : set.active ? "" : "inactive"}>
      <HeaderCell className="code">
        <Data value={set.name} />
      </HeaderCell>
      <Cell label="Type" className="code cell-short">
        {set.type}
      </Cell>
      <Cell label="TTL" className="code cell-short">
        <span title={describeTtl(draft?.value?.ttl ?? set.ttl)}>
          {draft?.value?.ttl ?? set.ttl}
        </span>
      </Cell>
      <Cell label="Records">
        {draft?.value ? (
          <Diff before={draft.base} after={draft.value} />
        ) : (
          <GroupRecordList records={set.records} />
        )}
        {isMerge && (
          <p className="row-note">
            <Badge tone="info">Merge</Badge> Combines with higher-precedence records.
          </p>
        )}
        {isDisabled && (
          <p className="row-note">
            <Badge tone="warning">Disabled</Badge> Excluded from linked zones.
          </p>
        )}
        {shownComment !== undefined && raw(shownComment) !== raw("") && (
          <p className="row-note">
            Comment: <Data value={shownComment} />
          </p>
        )}
        {shownWeights !== undefined && shownWeights !== null && shownWeights.length > 0 && (
          <p className="row-note">Weights: {shownWeights.join(", ")}</p>
        )}
        {shownExpires !== undefined && shownExpires !== null && (
          <p className="row-note">
            Expires at: <Time value={shownExpires} />
          </p>
        )}
        {isAutoHints && (
          <p className="row-note">
            <Badge tone="neutral">Auto hints</Badge>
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
            <Button
              small
              aria-label={`Delete ${label}`}
              onPress={() => {
                onPut(deletion(set, undefined));
              }}
            >
              Delete
            </Button>
          )}
        </Cell>
      )}
    </Row>
  );
});

function GroupRecordList({ records }: { records: Untrusted[] }) {
  return (
    <ul className="code-list">
      {records.map((record, i) => (
        <li key={i}>
          <Data value={record} />
        </li>
      ))}
    </ul>
  );
}
