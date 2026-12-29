import { api } from "../../api/client";
import type { Batch, RestoreTarget } from "../../api/types";
import { useAction } from "../../hooks/useAction";
import { useResource } from "../../hooks/useResource";
import { ChangeError, ResourceView } from "../../ui/Async";
import { Button } from "../../ui/Button";
import { Data } from "../../ui/Data";
import { Dialog } from "../../ui/Dialog";
import { Diff } from "../../ui/Diff";
import { Time } from "../../ui/Timestamp";
import { Notice } from "../../ui/Notice";
import { keyOf } from "../../untrusted";
import { useZone } from "./context";
import { ChangeName } from "./HistoryPage";
import { FindingList } from "./ReviewDialog";

interface RestoreDialogProps {
  target: RestoreTarget;
  batch: Batch;
  view?: string | undefined;
  canEdit?: boolean;
  onRestored: () => void;
  onClose: () => void;
}

const titles: Record<RestoreTarget["scope"], string> = {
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

/** Shows what a restoration changes before it is done. It is only for who edits: the API too. */
export function RestoreDialog({
  target,
  batch,
  view,
  canEdit: canEditProp,
  onRestored,
  onClose,
}: RestoreDialogProps) {
  const { zone, canEdit: zoneCanEdit } = useZone();
  const canEdit = canEditProp ?? zoneCanEdit;
  const plan = useResource(
    `restore/${keyOf(zone.name)}/${keyOf(view ?? "")}/${targetKey(target)}`,
    (signal) => api.planRestore(zone.name, target, signal, view),
  );
  const version = plan.data?.content_version;
  const restore = useAction(async () => {
    if (version === undefined) return;
    await api.restore(zone.name, target, version, view);
    onRestored();
  });
  const changes = plan.data?.changes ?? [];
  const problems = plan.data?.problems ?? [];
  const warnings = plan.data?.warnings ?? [];
  const generalProblems = problems.filter((p) => changes[p.index ?? -1] === undefined);
  const generalWarnings = warnings.filter((w) => changes[w.index ?? -1] === undefined);
  return (
    <Dialog title={titles[target.scope]} onClose={onClose} wide>
      <p>
        {target.scope === "instant"
          ? "What would change to bring the whole zone back to how it was after "
          : target.value === "after"
            ? "What would change to bring back the value that was not applied on "
            : "What would change to bring back the values from before "}
        <Time value={batch.time} />:
      </p>
      <ResourceView what="the comparison" resource={plan}>
        {() => (
          <>
            {problems.length > 0 && (
              <Notice tone="danger" title="The zone would not be valid with these values">
                <FindingList items={generalProblems} />
              </Notice>
            )}
            {generalWarnings.length > 0 && (
              <Notice tone="warning" title={generalWarnings.length === 1 ? "Warning" : "Warnings"}>
                <FindingList items={generalWarnings} />
              </Notice>
            )}
            {changes.length === 0 ? (
              <p className="empty">Nothing: the zone already has these values.</p>
            ) : (
              <ul className="review">
                {changes.map((change, i) => (
                  <li key={i} className="review-item">
                    <h3 className="code">
                      <ChangeName change={change} />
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
          It becomes a new change, published at once. The history is never rewritten.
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
