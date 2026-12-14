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
import { keyOf } from "../../untrusted";
import { useZone } from "./context";

interface RestoreDialogProps {
  target: RestoreTarget;
  batch: Batch;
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
  return scope === "rrset" ? keyOf(scope, batch, target.name, target.type) : keyOf(scope, batch);
}

/** Shows what a restoration changes before it is done. Readers only compare. */
export function RestoreDialog({ target, batch, onRestored, onClose }: RestoreDialogProps) {
  const { zone, canEdit } = useZone();
  const plan = useResource(`restore/${keyOf(zone.name)}/${targetKey(target)}`, (signal) =>
    api.planRestore(zone.name, target, signal),
  );
  const version = plan.data?.version;
  const restore = useAction(async () => {
    if (version === undefined) return;
    await api.restore(zone.name, target, version);
    onRestored();
  });
  const changes = plan.data?.changes ?? [];
  return (
    <Dialog title={titles[target.scope]} onClose={onClose} wide>
      <p>
        {target.scope === "instant"
          ? "What would change to bring the whole zone back to how it was after "
          : "What would change to bring back the values from before "}
        <Time value={batch.time} />:
      </p>
      <ResourceView what="the comparison" resource={plan}>
        {() =>
          changes.length === 0 ? (
            <p className="empty">Nothing: the zone already has these values.</p>
          ) : (
            <ul className="review">
              {changes.map((change) => (
                <li key={keyOf(change.name, change.type)} className="review-item">
                  <h3 className="code">
                    <Data value={change.name} /> {change.type}
                  </h3>
                  <Diff before={change.before} after={change.after} />
                </li>
              ))}
            </ul>
          )
        }
      </ResourceView>
      <ChangeError
        title="Nothing was restored"
        change={restore}
        advice="Compare again: if it was done, there is nothing left to restore."
      />
      <div className="dialog-actions">
        {canEdit && (
          <p className="muted">
            It becomes a new change, published at once. The history is never rewritten.
          </p>
        )}
        <Button onPress={onClose}>{canEdit ? "Cancel" : "Close"}</Button>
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
            isDisabled={changes.length === 0}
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
