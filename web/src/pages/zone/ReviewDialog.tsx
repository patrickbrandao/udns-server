import { ApiError, errorMessage, mayBeDone } from "../../api/client";
import type { Conflict, ProblemItem } from "../../api/types";
import { useExtras } from "../../layout/extras";
import { ServerState } from "../../layout/StatusBanner";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Data } from "../../ui/Data";
import { Dialog } from "../../ui/Dialog";
import { Diff, Value } from "../../ui/Diff";
import { Notice } from "../../ui/Notice";
import { plain } from "../../untrusted";
import { draftKey, type Draft, type Drafts } from "./drafts";

/** Why the last attempt to save failed, tied to the changes it was about. */
export interface SaveFailure {
  error: unknown;
  /** Keys of the changes sent, in order: the API answers by position. */
  keys: string[];
  /** The attempt before this one ended without anybody saying whether they were saved. */
  unsure: boolean;
  /** How many of them the server already had, since that attempt: they are not pending anymore. */
  there: number;
}

function problemsOf(failure: SaveFailure | undefined, key: string): ProblemItem[] {
  if (!(failure?.error instanceof ApiError)) return [];
  return (failure.error.problem.errors ?? []).filter(
    (e) => e.index !== null && failure.keys[e.index] === key,
  );
}

/** Whether the API said which changes are in conflict: each one explains itself on the list. */
function hasConflicts({ error }: SaveFailure): boolean {
  return error instanceof ApiError && (error.problem.conflicts ?? []).length > 0;
}

function titleOf({ error, unsure }: SaveFailure): string {
  if (mayBeDone(error)) return "The changes may have been saved";
  return unsure
    ? "Nothing was saved now, but the attempt before may have saved the changes"
    : "Nothing was saved";
}

/** The conflict of a change, until it starts from the version that is on the server now. */
export function openConflict(failure: SaveFailure | undefined, draft: Draft): Conflict | undefined {
  if (!(failure?.error instanceof ApiError)) return undefined;
  const key = draftKey(draft);
  const conflict = failure.error.problem.conflicts?.find((c) => draftKey(c) === key);
  const solved = (draft.base?.version ?? null) === (conflict?.current?.version ?? null);
  return solved ? undefined : conflict;
}

/** Sets that become active again when the draft deletes the one that had won (specs/008). */
export function reactivated(draft: Draft): string[] {
  return draft.value === null ? (draft.base?.supersedes ?? []) : [];
}

interface ReviewDialogProps {
  drafts: Drafts;
  failure: SaveFailure | undefined;
  saving: boolean;
  onEdit: (draft: Draft) => void;
  onSave: () => void;
  onClose: () => void;
}

/** Every pending change before it is saved, and what to do when the save was refused. */
export function ReviewDialog({
  drafts,
  failure,
  saving,
  onEdit,
  onSave,
  onClose,
}: ReviewDialogProps) {
  const { list } = drafts;
  const extras = useExtras();
  const open = list.filter((d) => openConflict(failure, d) !== undefined).length;
  const general =
    failure?.error instanceof ApiError
      ? (failure.error.problem.errors ?? []).filter((e) => e.index === null || e.index < 0)
      : [];

  return (
    <Dialog title="Review pending changes" onClose={onClose} wide>
      <ServerState />
      {extras.review}
      {failure !== undefined && !hasConflicts(failure) && (
        <Notice tone="danger" alert title={titleOf(failure)}>
          <p>
            <Data sentence value={errorMessage(failure.error)} />
          </p>
          {general.map((e, i) => (
            <p key={i}>
              <Data sentence value={e.detail} />
            </p>
          ))}
          {(failure.unsure || mayBeDone(failure.error)) && (
            <p>
              Your changes are still here. Save them again: the server refuses what changed after
              you read it, and this page then shows what it has.
            </p>
          )}
        </Notice>
      )}
      {failure !== undefined && failure.there > 0 && (
        <Notice
          tone="ok"
          title={
            failure.there === 1
              ? "1 change was already saved"
              : `${String(failure.there)} changes were already saved`
          }
        >
          <p>What is below was not saved yet.</p>
        </Notice>
      )}
      {open > 0 && (
        <Notice
          tone="warning"
          alert
          title={
            failure?.unsure
              ? "Nothing was saved now: the same records changed after you read them"
              : "Nothing was saved: somebody changed the same records"
          }
        >
          {failure?.unsure && (
            <p>It may have been your earlier attempt, which had no answer, or somebody else.</p>
          )}
          <p>
            {open === 1 ? "One change needs" : `${String(open)} changes need`} a decision. Your
            values are kept.
          </p>
        </Notice>
      )}
      {list.length === 0 && <p>There are no pending changes.</p>}
      <ul className="review">
        {list.map((draft) => {
          const key = draftKey(draft);
          const conflict = openConflict(failure, draft);
          const problems = problemsOf(failure, key);
          const again = reactivated(draft);
          const label = `${plain(draft.name)} ${draft.type}`;
          return (
            <li key={key} className="review-item">
              <div className="review-head">
                <h3>
                  <span className="code">
                    <Data value={draft.name} /> {draft.type}
                  </span>
                </h3>
                <ChangeBadge draft={draft} />
              </div>
              {problems.map((p, i) => (
                <p key={i} className="field-error">
                  <Data sentence value={p.detail} />
                </p>
              ))}
              {again.length > 0 && (
                <p>
                  Deleting it makes another type at this name active again:{" "}
                  <strong>{again.join(", ")}</strong>.
                </p>
              )}
              {conflict ? (
                <div className="sides">
                  <section aria-label={`Your value of ${label}`}>
                    <h4>Your value</h4>
                    {draft.value === null ? <p>Delete the record set</p> : null}
                    {draft.value !== null && <Value value={draft.value} />}
                    <div className="row">
                      <Button
                        small
                        aria-label={`Use your value of ${label}`}
                        onPress={() => {
                          drafts.put({ ...draft, base: conflict.current });
                        }}
                      >
                        Use your value
                      </Button>
                      {draft.value !== null && (
                        <Button
                          small
                          aria-label={`Edit your value of ${label}`}
                          onPress={() => {
                            onEdit(draft);
                          }}
                        >
                          Edit
                        </Button>
                      )}
                    </div>
                  </section>
                  <section aria-label={`Current value of ${label}`}>
                    <h4>
                      Current value
                      {conflict.current && (
                        <>
                          , by <Data value={conflict.current.updated_by} />
                        </>
                      )}
                    </h4>
                    <Value value={conflict.current} />
                    <Button
                      small
                      aria-label={`Keep the current value of ${label}`}
                      onPress={() => {
                        drafts.remove(key);
                      }}
                    >
                      Keep the current value
                    </Button>
                  </section>
                </div>
              ) : (
                <>
                  <Diff before={draft.base} after={draft.value} />
                  <div className="row">
                    {draft.value !== null && (
                      <Button
                        small
                        aria-label={`Edit ${label}`}
                        onPress={() => {
                          onEdit(draft);
                        }}
                      >
                        Edit
                      </Button>
                    )}
                    <Button
                      small
                      aria-label={`Undo the change to ${label}`}
                      onPress={() => {
                        drafts.remove(key);
                      }}
                    >
                      Undo
                    </Button>
                  </div>
                </>
              )}
            </li>
          );
        })}
      </ul>
      <div className="dialog-actions">
        <p className="muted">All of them are saved together, or none is.</p>
        <Button onPress={onClose}>Close</Button>
        <Button
          look="primary"
          isDisabled={list.length === 0 || open > 0}
          isPending={saving}
          onPress={onSave}
        >
          {list.length === 1 ? "Save 1 change" : `Save ${String(list.length)} changes`}
        </Button>
      </div>
    </Dialog>
  );
}

export function ChangeBadge({ draft }: { draft: Draft }) {
  if (draft.value === null) return <Badge tone="danger">To be deleted</Badge>;
  return draft.base === null ? <Badge tone="ok">New</Badge> : <Badge tone="info">Changed</Badge>;
}
