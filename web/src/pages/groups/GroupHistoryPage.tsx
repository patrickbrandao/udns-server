import { Fragment, useState } from "react";
import { useSearchParams } from "react-router";
import { api } from "../../api/client";
import type { GroupHistoryBatch, GroupHistoryChange, RestoreTarget } from "../../api/types";
import { useAction } from "../../hooks/useAction";
import { usePages } from "../../hooks/usePages";
import { useResource } from "../../hooks/useResource";
import { ChangeError, PagesView, ResourceView } from "../../ui/Async";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Data } from "../../ui/Data";
import { Dialog } from "../../ui/Dialog";
import { Diff } from "../../ui/Diff";
import { Notice } from "../../ui/Notice";
import { useNotify } from "../../ui/notifications";
import { origins } from "../../ui/origins";
import { SearchField } from "../../ui/SearchField";
import { fullTime } from "../../ui/time";
import { Time } from "../../ui/Timestamp";
import { keyOf, plain, raw } from "../../untrusted";
import { FindingList } from "../zone/ReviewDialog";
import { useRecordGroup } from "./context";
import { GroupImpactSection } from "./GroupWarningsNotice";

/** Timeline of a Record Group: who changed what, impact-previewed diff, and restoration. */
export function GroupHistoryPage() {
  const { group, reload } = useRecordGroup();
  const notify = useNotify();
  const [params] = useSearchParams();
  const name = (params.get("name") ?? "").trim();
  const pages = usePages(`group-history/${group.name}/${name}`, (cursor, signal) =>
    api.listGroupHistory(group.name, name, cursor, signal),
  );
  const [target, setTarget] = useState<{ target: RestoreTarget; batch: GroupHistoryBatch }>();

  return (
    <>
      <div className="toolbar" role="search" aria-label="Filter group history">
        <SearchField
          code
          param="name"
          label="Changes to the name"
          placeholder="Relative name, as www or @"
        />
      </div>
      <PagesView
        what="the history"
        pages={pages}
        empty={
          <p>
            {name === ""
              ? "No change is kept for this record group. The history goes back 90 days, unless the server was set to another time."
              : "No change to this name is kept."}
          </p>
        }
      >
        {(batches) => (
          <ol className="timeline">
            {batches.map((batch, i) => (
              <GroupBatchItem
                key={batch.id}
                batch={batch}
                newest={i === 0 && name === ""}
                onRestore={(next) => {
                  setTarget({ target: next, batch });
                }}
              />
            ))}
          </ol>
        )}
      </PagesView>
      {target && (
        <GroupRestoreDialog
          {...target}
          onClose={() => {
            setTarget(undefined);
          }}
          onRestored={() => {
            setTarget(undefined);
            notify("Restored as a new change.");
            pages.reload();
            reload();
          }}
        />
      )}
    </>
  );
}

interface GroupBatchItemProps {
  batch: GroupHistoryBatch;
  newest: boolean;
  onRestore: (target: RestoreTarget) => void;
}

function GroupBatchItem({ batch, newest, onRestore }: GroupBatchItemProps) {
  const { canEdit } = useRecordGroup();
  const [open, setOpen] = useState(false);
  const count = batch.changes.length;
  const when = fullTime(new Date(batch.time));
  const records = batch.changes.some((c) => c.item === "group_rrset" && c.applied);
  const lost = batch.changes.filter((c) => !c.applied).length;
  const label = `${open ? "Hide" : "Show"} ${count === 1 ? "1 change" : `${String(count)} changes`}`;
  const listId = `group-changes-${batch.id}`;

  return (
    <li className="timeline-item">
      <div className="timeline-head">
        <h2>
          <Time value={batch.time} />
        </h2>
        <p>
          {raw(batch.author) === raw("") ? (
            batch.origin === "server" ? (
              <>
                <strong>The server</strong>{" "}
                <span className="muted">
                  on <Data value={batch.server} />
                </span>
              </>
            ) : (
              <span className="muted">
                via {origins[batch.origin]}, on <Data value={batch.server} />
              </span>
            )
          ) : (
            <>
              <strong>
                <Data value={batch.author} />
              </strong>{" "}
              <span className="muted">
                via {origins[batch.origin]}, on <Data value={batch.server} />
              </span>
            </>
          )}
        </p>
        <p className="code">
          {batch.changes.slice(0, 3).map((c, i) => (
            <Fragment key={i}>
              {i > 0 && ", "}
              <GroupChangeName change={c} />
            </Fragment>
          ))}
          {count > 3 && <span className="muted"> and {count - 3} more</span>}
        </p>
        {lost > 0 && (
          <Badge tone="warning">{lost === count ? "Not applied" : "Partly applied"}</Badge>
        )}
      </div>
      <div className="row">
        <Button
          small
          aria-expanded={open}
          aria-controls={listId}
          aria-label={`${label} of ${when}`}
          onPress={() => {
            setOpen(!open);
          }}
        >
          {label}
        </Button>
        {canEdit && !newest && (
          <Button
            small
            aria-label={`Compare with now the record group after ${when}`}
            onPress={() => {
              onRestore({ scope: "instant", batch: batch.id });
            }}
          >
            Compare with now
          </Button>
        )}
        {canEdit && records && (
          <Button
            small
            aria-label={`Undo this batch of ${when}`}
            onPress={() => {
              onRestore({ scope: "batch", batch: batch.id });
            }}
          >
            Undo this batch
          </Button>
        )}
      </div>
      <ul id={listId} className="review" hidden={!open}>
        {open &&
          batch.changes.map((change, i) => (
            <li key={i} className="review-item">
              <div className="review-head">
                <h3 className="code">
                  <GroupChangeName change={change} />
                </h3>
                {!change.applied && <Badge tone="warning">Not applied</Badge>}
              </div>
              {!change.applied && <p>A newer version, from another server, had already won.</p>}
              {change.item === "group_rrset" && (
                <Diff before={change.before} after={change.after} />
              )}
              {canEdit && change.name !== null && change.type !== null && (
                <Button
                  small
                  aria-label={
                    change.applied
                      ? `Restore the previous value of ${plain(change.name)} ${change.type}, before ${when}`
                      : `Restore the value of ${plain(change.name)} ${change.type} that was not applied on ${when}`
                  }
                  onPress={() => {
                    if (change.name === null || change.type === null) return;
                    onRestore({
                      scope: "rrset",
                      batch: batch.id,
                      name: raw(change.name),
                      type: change.type,
                      value: change.applied ? "before" : "after",
                    });
                  }}
                >
                  {change.applied ? "Restore the previous value" : "Restore this value"}
                </Button>
              )}
            </li>
          ))}
      </ul>
    </li>
  );
}

function GroupChangeName({ change: { action, name, type } }: { change: GroupHistoryChange }) {
  if (name !== null) {
    return (
      <>
        <Data value={name} /> {type}
      </>
    );
  }
  return <>Record group {action}</>;
}

const restoreTitles: Record<RestoreTarget["scope"], string> = {
  rrset: "Restore a record set",
  batch: "Undo a batch",
  instant: "Compare with now",
};

function targetKey(target: RestoreTarget): string {
  const { scope, batch } = target;
  if (scope === "instant") return keyOf(scope, batch);
  const value = target.value ?? "before";
  return scope === "batch"
    ? keyOf(scope, batch, value)
    : keyOf(scope, batch, value, target.name, target.type);
}

function GroupRestoreDialog({
  target,
  batch,
  onRestored,
  onClose,
}: {
  target: RestoreTarget;
  batch: GroupHistoryBatch;
  onRestored: () => void;
  onClose: () => void;
}) {
  const { group, canEdit } = useRecordGroup();
  const plan = useResource(`group-restore/${group.name}/${targetKey(target)}`, (signal) =>
    api.restoreGroup(group.name, target, { dryRun: true, signal }),
  );
  const version = plan.data?.content_version;
  const restore = useAction(async () => {
    if (version === undefined) return;
    await api.restoreGroup(group.name, target, { version });
    onRestored();
  });

  const changes = plan.data?.changes ?? [];
  const problems = plan.data?.problems ?? [];
  const warnings = plan.data?.warnings ?? [];
  const generalProblems = problems.filter((p) => changes[p.index ?? -1] === undefined);
  const generalWarnings = warnings.filter((w) => changes[w.index ?? -1] === undefined);

  return (
    <Dialog title={restoreTitles[target.scope]} onClose={onClose} wide>
      <p>
        {target.scope === "instant"
          ? "What would change to bring the record group back to how it was after "
          : target.value === "after"
            ? "What would change to bring back the value that was not applied on "
            : "What would change to bring back the values from before "}
        <Time value={batch.time} />:
      </p>
      <ResourceView what="the comparison" resource={plan}>
        {(data) => (
          <>
            <GroupImpactSection
              totalCount={data.impacted_zones_count}
              impacts={data.impacted_zones}
            />
            {problems.length > 0 && (
              <Notice tone="danger" title="The record group would not be valid with these values">
                <FindingList items={generalProblems} />
              </Notice>
            )}
            {generalWarnings.length > 0 && (
              <Notice tone="warning" title={generalWarnings.length === 1 ? "Warning" : "Warnings"}>
                <FindingList items={generalWarnings} />
              </Notice>
            )}
            {changes.length === 0 ? (
              <p className="empty">Nothing: the record group already has these values.</p>
            ) : (
              <ul className="review">
                {changes.map((change, i) => (
                  <li key={i} className="review-item">
                    <h3 className="code">
                      <GroupChangeName change={change} />
                    </h3>
                    {problems
                      .filter((p) => p.index === i)
                      .map((problem, j) => (
                        <p key={j} className="field-error">
                          <Data sentence value={problem.detail} />
                        </p>
                      ))}
                    {warnings
                      .filter((w) => w.index === i)
                      .map((warning, j) => (
                        <p key={j} className="row-note">
                          <Data sentence value={warning.detail} />
                        </p>
                      ))}
                    <Diff before={change.before} after={change.after} />
                  </li>
                ))}
              </ul>
            )}
          </>
        )}
      </ResourceView>
      <ChangeError
        title="Nothing was restored"
        change={restore}
        advice="Compare again: if it was done, there is nothing left to restore."
      />
      <div className="dialog-actions">
        <p className="muted">
          It becomes a new change, published at once to all linked zones. The history is never
          rewritten.
        </p>
        <Button onPress={onClose}>Cancel</Button>
        {canEdit && restore.error !== undefined && (
          <Button
            onPress={() => {
              restore.settle();
              plan.reload();
            }}
          >
            Compare again
          </Button>
        )}
        {canEdit && (
          <Button
            look="primary"
            isDisabled={changes.length === 0 || problems.length > 0}
            isPending={restore.pending}
            onPress={restore.run}
          >
            {changes.length === 1 ? "Restore 1 set" : `Restore ${String(changes.length)} sets`}
          </Button>
        )}
      </div>
    </Dialog>
  );
}
