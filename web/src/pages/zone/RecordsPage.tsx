import { memo, useCallback, useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { api, ApiError, isStale, mayBeDone } from "../../api/client";
import type { RRset } from "../../api/types";
import { displayName } from "../../dns/names";
import {
  allRecordTypes,
  canonicalType,
  describeTtl,
  filterTypeError,
  ttlError,
  viewForbiddenTypes,
} from "../../dns/records";
import { usePages } from "../../hooks/usePages";
import { useResource } from "../../hooks/useResource";
import { PagesView } from "../../ui/Async";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Data } from "../../ui/Data";
import { Dialog } from "../../ui/Dialog";
import { Diff } from "../../ui/Diff";
import { Checkbox, SelectField, TextField } from "../../ui/fields";
import { Notice } from "../../ui/Notice";
import { followPending } from "../../layout/bars";
import { ServerState } from "../../layout/StatusBanner";
import { useNotify } from "../../ui/notifications";
import { SearchField } from "../../ui/SearchField";
import { useUnsaved } from "../../ui/unsaved";
import { Cell, HeaderCell, Row, Table } from "../../ui/Table";
import { Time } from "../../ui/Timestamp";
import { keyOf, plain, raw, type Untrusted } from "../../untrusted";
import { useZone } from "./context";
import { alreadyThere, draftKey, openConflict, setAfter, toChange, type Draft } from "./drafts";
import { OnlyReads } from "./OnlyReads";
import { zonePath } from "./path";
import { RecordDialog } from "./RecordDialog";
import { ChangeBadge, reactivated, ReviewDialog } from "./ReviewDialog";

/** Whether the API accepts deleting the set: a zone always keeps its SOA and NS records. */
function canDelete(set: { name: Untrusted; type: string }, namedView: boolean): boolean {
  if (namedView) return true;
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

const CUSTOM_FILTER_TYPE = "__custom__";

/** Records of a zone, with filters. Changes wait on the screen and are saved as one batch. */
export function RecordsPage() {
  const { zone, reload, drafts, draftView, syncView, discardDrafts, canEdit } = useZone();
  const notify = useNotify();
  const [params, setParams] = useSearchParams();
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  const [editing, setEditing] = useState<{ draft: Draft | undefined }>();
  const [reviewing, setReviewing] = useState(false);
  const [bulkTtl, setBulkTtl] = useState(false);
  const [customFilterOpen, setCustomFilterOpen] = useState(false);
  const [customFilterValue, setCustomFilterValue] = useState("");
  const [customFilterError, setCustomFilterError] = useState<string>();
  const view = (params.get("view") ?? "").trim();
  const [shownView, setShownView] = useState(view);
  if (shownView !== view) {
    setShownView(view);
    setSelected(new Set());
    setEditing(undefined);
    setReviewing(false);
    setBulkTtl(false);
    setCustomFilterOpen(false);
    setCustomFilterValue("");
    setCustomFilterError(undefined);
  }
  const namedView = view !== "";
  const name = (params.get("name") ?? "").trim();
  const type = canonicalType(params.get("type") ?? "");
  const inactive = params.get("inactive") === "true";

  const viewsResource = useResource(`views/${keyOf(zone.name)}`, (signal) =>
    api.listViews(zone.name, signal),
  );
  const namedViews = viewsResource.data
    ? [...viewsResource.data.items].sort(
        (a, b) => a.priority - b.priority || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0),
      )
    : [];
  const activeViewInfo = namedView ? namedViews.find((v) => v.name === view) : undefined;
  const hasUnsaved = drafts.list.length > 0 || drafts.undone > 0 || drafts.saving;
  const draftsMatch = draftView === view;

  useEffect(() => {
    if (!hasUnsaved) syncView(view);
  }, [hasUnsaved, syncView, view]);

  const pages = usePages(
    `rrsets/${keyOf(zone.name)}/${keyOf(view)}/${type}/${String(inactive)}/${name}`,
    (cursor, signal) =>
      api.rrsets(
        zone.name,
        { search: name, type, inactive, ...(namedView ? { view } : {}) },
        cursor,
        signal,
      ),
    drafts.saves,
  );
  const missingView =
    namedView &&
    pages.error instanceof ApiError &&
    (pages.error.status === 404 || pages.error.status === 400);

  /** Whether the list has a set that was just saved. The names of a zone are in small letters. */
  const shows = (set: RRset) =>
    (type === "" || set.type === type) &&
    !inactive &&
    keyOf(set.name).includes(keyOf(name.toLowerCase()));
  const items =
    pages.items &&
    (draftsMatch ? drafts.current(pages.items, pages.at, shows, !pages.hasMore) : pages.items);

  /** Ends a save that worked. */
  const ended = (sent: Draft[], text: string, targetView: string) => {
    const keys = sent.map(draftKey);
    setReviewing(false);
    setSelected((previous) => new Set([...previous].filter((key) => !keys.includes(key))));
    notify(text);
    reload();
    if (targetView !== "") viewsResource.reload();
  };
  const runSave = async () => {
    if (!draftsMatch) return;
    const targetView = draftView;
    const sent = drafts.list;
    if (sent.length === 0) return;
    const epoch = drafts.start(sent);
    if (epoch === null) return;
    let result;
    try {
      result = await api.saveBatch(
        zone.name,
        sent.map(toChange),
        targetView === "" ? undefined : targetView,
      );
    } catch (error) {
      if (!drafts.isCurrent(epoch)) return;
      const there = alreadyThere(sent, drafts.unsure, error).length;
      drafts.fail(sent, error, epoch);
      if (there === sent.length) {
        ended(
          sent,
          there === 1 ? "The change was already saved." : "They were already saved.",
          targetView,
        );
        return;
      }
      setReviewing(true);
      // The list behind the review shows what there is. The changes keep the version they had.
      if (mayBeDone(error) || there > 0 || isStale(error)) {
        pages.reload();
        // The zone itself may be gone, or out of the reach of the account.
        reload();
        if (targetView !== "") viewsResource.reload();
      }
      return;
    }
    if (!drafts.isCurrent(epoch)) return;
    drafts.settle(sent, (draft) => setAfter(draft, result), epoch);
    ended(
      sent,
      sent.length === 1 ? "1 change saved." : `${String(sent.length)} changes saved.`,
      targetView,
    );
  };
  /** A save that has changes in conflict is always refused: each of them needs a decision first. */
  const startSave = () => {
    if (!draftsMatch) return;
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

  const changeView = (next: string) => {
    if (next === view || drafts.saving) return;
    setFilter("view", next);
  };

  const { get, put, remove } = drafts;
  const viewDrafts = useMemo(() => (draftsMatch ? drafts.list : []), [draftsMatch, drafts.list]);
  const viewGet = useCallback(
    (key: string) => (draftsMatch ? get(key) : undefined),
    [draftsMatch, get],
  );
  const viewPut = useCallback(
    (...next: Draft[]) => {
      if (draftsMatch) put(...next);
    },
    [draftsMatch, put],
  );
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

  const added = viewDrafts.filter((d) => d.base === null);
  const chosen = (items ?? []).filter((s) => selected.has(draftKey(s)));
  const filtered = name !== "" || type !== "" || inactive;
  const pending = viewDrafts.length;
  const pendingUndone = draftsMatch ? drafts.undone : 0;
  const availableTypes = useMemo(() => {
    const base = namedView
      ? allRecordTypes.filter((t) => !viewForbiddenTypes.has(t.type))
      : allRecordTypes;
    const known = new Set(base.map((t) => t.type));
    const extras = new Set<string>();
    for (const set of items ?? []) {
      if (!known.has(set.type) && (!namedView || !viewForbiddenTypes.has(set.type))) {
        extras.add(set.type);
      }
    }
    for (const draft of viewDrafts) {
      if (!known.has(draft.type) && (!namedView || !viewForbiddenTypes.has(draft.type))) {
        extras.add(draft.type);
      }
    }
    if (type !== "" && type !== CUSTOM_FILTER_TYPE && !known.has(type)) extras.add(type);
    return [...base.map((t) => t.type), ...[...extras].sort()];
  }, [items, namedView, type, viewDrafts]);
  const applyCustomTypeFilter = () => {
    const err = filterTypeError(customFilterValue, namedView);
    if (err !== undefined) {
      setCustomFilterError(err);
      return;
    }
    const next = canonicalType(customFilterValue);
    setCustomFilterError(undefined);
    setCustomFilterOpen(false);
    setFilter("type", next);
  };
  const inactiveCount = namedView ? (activeViewInfo?.inactive ?? 0) : zone.inactive_rrset_count;

  return (
    <>
      <div className="toolbar">
        <div className="toolbar-filters" role="search" aria-label="Filter records">
          {(namedViews.length > 0 || namedView) && (
            <SelectField
              label="View"
              value={view}
              disabled={drafts.saving}
              options={[
                { value: "", label: "Default" },
                ...namedViews.map((v) => ({
                  value: v.name,
                  label: `${v.name} (priority ${String(v.priority)})`,
                })),
              ]}
              onChange={changeView}
            />
          )}
          <SearchField code param="name" label="Name" placeholder="Part of the name" />
          <SelectField
            label="Type"
            value={customFilterOpen ? CUSTOM_FILTER_TYPE : type}
            options={[
              { value: "", label: "All" },
              ...availableTypes.map((t) => ({ value: t, label: t })),
              { value: CUSTOM_FILTER_TYPE, label: "Other (TYPEnnn)…" },
            ]}
            onChange={(value) => {
              if (value === CUSTOM_FILTER_TYPE) {
                setCustomFilterOpen(true);
                setCustomFilterValue("");
                setCustomFilterError(undefined);
              } else {
                setCustomFilterOpen(false);
                setCustomFilterError(undefined);
                setFilter("type", value);
              }
            }}
          />
          {customFilterOpen && (
            <div className="row">
              <TextField
                code
                label="Custom type"
                placeholder="TYPE65280"
                value={customFilterValue}
                error={customFilterError}
                onChange={(value) => {
                  setCustomFilterValue(value);
                  if (customFilterError !== undefined) setCustomFilterError(undefined);
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    applyCustomTypeFilter();
                  }
                }}
              />
              <Button small onPress={applyCustomTypeFilter}>
                Apply type filter
              </Button>
            </div>
          )}
          {!missingView && (inactiveCount > 0 || inactive) && (
            <Checkbox
              label={`Only inactive (${String(inactiveCount)})`}
              checked={inactive}
              onChange={(checked) => {
                setFilter("inactive", checked ? "true" : "");
              }}
            />
          )}
        </div>
        {canEdit && !missingView && (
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

      {missingView && (
        <Notice tone="warning" title="View not found">
          <p>
            There is no named view{" "}
            <code>
              <Data value={view} />
            </code>{" "}
            in this zone.
          </p>
          <div className="row">
            <Button
              small
              look="primary"
              isDisabled={drafts.saving}
              onPress={() => {
                changeView("");
              }}
            >
              Switch to Default view
            </Button>
            <Link className="button button-plain button-small" to={zonePath(zone.name, "views")}>
              Manage views
            </Link>
          </div>
        </Notice>
      )}

      {namedView && !missingView && (
        <Notice
          tone="info"
          title={
            <>
              View <Data value={view} />
            </>
          }
        >
          <p>
            This view stores only overridden record sets. All other record sets, including{" "}
            <code>SOA</code> and managed DNSSEC records, are inherited from the Default view.
            Deleting a record set here removes the override so it falls back to Default.
          </p>
        </Notice>
      )}

      {!missingView && added.length > 0 && (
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
                  {draft.value === null ? (
                    <ChangeBadge draft={draft} />
                  ) : (
                    <RecordList records={draft.value.records} />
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

      {!missingView && canEdit && chosen.length > 0 && (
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
              viewPut(
                ...chosen
                  .filter((set) => canDelete(set, namedView))
                  .map((set) => deletion(set, viewGet(draftKey(set)))),
              );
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

      {!missingView && (
        <PagesView
          what="records"
          pages={{ ...pages, items }}
          empty={
            <p>
              {filtered
                ? "No record set matches this filter."
                : namedView
                  ? "No overridden record sets in this view. All queries matching this view inherit records from the Default view."
                  : "No record sets."}
            </p>
          }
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
                    namedView={namedView}
                    draft={viewGet(key)}
                    selected={selected.has(key)}
                    canEdit={canEdit}
                    onSelect={select}
                    onEdit={edit}
                    onPut={viewPut}
                    onUndo={remove}
                  />
                );
              })}
            </Table>
          )}
        </PagesView>
      )}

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
              {!canEdit && " You can only read this zone now: they cannot be saved."}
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
                    Review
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
          zoneName={zone.name}
          view={namedView ? view : undefined}
          draft={editing.draft}
          canEdit={canEdit}
          conflict={
            draftsMatch && editing.draft ? openConflict(drafts.failure, editing.draft) : undefined
          }
          isTaken={(key) =>
            viewGet(key) !== undefined || (items ?? []).some((s) => draftKey(s) === key)
          }
          onApply={(draft) => {
            viewPut(draft);
            setEditing(undefined);
          }}
          onClose={() => {
            setEditing(undefined);
          }}
        />
      )}
      {reviewing && !editing && draftsMatch && (
        <ReviewDialog
          zoneName={zone.name}
          view={draftView === "" ? undefined : draftView}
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
      {bulkTtl && (
        <BulkTtlDialog
          count={chosen.length}
          canEdit={canEdit}
          onClose={() => {
            setBulkTtl(false);
          }}
          onApply={(ttl) => {
            viewPut(
              ...chosen
                .filter((set) => set.editable && (!namedView || !viewForbiddenTypes.has(set.type)))
                .map((set) => viewGet(draftKey(set)) ?? unchanged(set))
                .flatMap(({ name, type, base, value, meta }) =>
                  value
                    ? [
                        {
                          name,
                          type,
                          base,
                          value: { ...value, ttl },
                          ...(meta !== undefined ? { meta } : {}),
                        },
                      ]
                    : [],
                ),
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
  namedView: boolean;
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
  const { set, zone, namedView, draft, selected, canEdit, onSelect, onEdit, onPut, onUndo } = props;
  const key = draftKey(set);
  const label = `${plain(set.name)} ${set.type}`;
  const editable = set.editable && (!namedView || !viewForbiddenTypes.has(set.type));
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
        <span title={describeTtl(draft?.value?.ttl ?? set.ttl)}>
          {draft?.value?.ttl ?? set.ttl}
        </span>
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
        {(draft?.meta?.disabled ?? set.disabled) === true && (
          <p className="row-note">
            <Badge tone="warning">Disabled</Badge> Excluded from DNS answers, DNSSEC and AXFR.
          </p>
        )}
        {(() => {
          const shownComment = draft?.meta?.comment ?? set.comment;
          return shownComment !== undefined && raw(shownComment) !== raw("") ? (
            <p className="row-note">
              Comment: <Data value={shownComment} />
            </p>
          ) : null;
        })()}
        {(() => {
          const shownWeights =
            draft?.meta?.weights !== undefined ? draft.meta.weights : set.weights;
          return shownWeights !== undefined && shownWeights !== null && shownWeights.length > 0 ? (
            <p className="row-note">Weights: {shownWeights.join(", ")}</p>
          ) : null;
        })()}
        {(() => {
          const shownExpires =
            draft?.meta?.expires_at !== undefined ? draft.meta.expires_at : set.expires_at;
          return shownExpires !== undefined && shownExpires !== null ? (
            <p className="row-note">
              Expires at: <Time value={shownExpires} />
            </p>
          ) : null;
        })()}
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
          {editable && draft?.value !== null && (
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
            canDelete(set, namedView) && (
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
  canEdit,
  onApply,
  onClose,
}: {
  count: number;
  canEdit: boolean;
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
          if (canEdit && found === undefined) onApply(Number(ttl));
        }}
      >
        {!canEdit && <OnlyReads what="this" />}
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
