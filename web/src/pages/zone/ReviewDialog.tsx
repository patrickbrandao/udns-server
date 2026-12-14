import { ApiError, errorMessage, mayBeDone } from "../../api/client";
import type { Finding } from "../../api/types";
import { useExtras } from "../../layout/extras";
import { ReviewedServerState } from "../../layout/StatusBanner";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Data } from "../../ui/Data";
import { Dialog } from "../../ui/Dialog";
import { Diff, Value } from "../../ui/Diff";
import { Notice } from "../../ui/Notice";
import { plain } from "../../untrusted";
import {
  draftKey,
  isBack,
  openConflict,
  type Draft,
  type Drafts,
  type SaveFailure,
} from "./drafts";
import { OnlyReads } from "./OnlyReads";

function problemsOf(failure: SaveFailure | undefined, key: string): Finding[] {
  if (!(failure?.error instanceof ApiError)) return [];
  return (failure.error.problem.errors ?? []).filter((e) => {
    const sent = failure.sent[e.index ?? -1];
    return sent !== undefined && draftKey(sent) === key;
  });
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

/** Sets that become active again when the draft deletes the one that had won (specs/008). */
export function reactivated(draft: Draft): string[] {
  return draft.value === null ? (draft.base?.supersedes ?? []) : [];
}

interface ReviewDialogProps {
  drafts: Drafts;
  saving: boolean;
  /** Whether the account still changes the zone. */
  canEdit: boolean;
  onEdit: (draft: Draft) => void;
  onSave: () => void;
  onClose: () => void;
}

/** Changes to look at, without anything to do with them. */
export function DraftList({ drafts }: { drafts: Draft[] }) {
  if (drafts.length === 0) return null;
  return (
    <ul className="review">
      {drafts.map((draft) => (
        <li key={draftKey(draft)} className="review-item">
          <div className="review-head">
            <h2>
              <span className="code">
                <Data value={draft.name} /> {draft.type}
              </span>
            </h2>
            <ChangeBadge draft={draft} />
          </div>
          <Diff before={draft.base} after={draft.value} />
        </li>
      ))}
    </ul>
  );
}

/** Every pending change before it is saved, and what to do when the save was refused. */
export function ReviewDialog(props: ReviewDialogProps) {
  const { drafts, saving, canEdit, onEdit, onSave, onClose } = props;
  const { list, failure } = drafts;
  const extras = useExtras();
  const open = list.filter((d) => openConflict(failure, d) !== undefined).length;
  const general =
    failure?.error instanceof ApiError
      ? (failure.error.problem.errors ?? []).filter((e) => e.index === null || e.index < 0)
      : [];

  return (
    <Dialog title="Review pending changes" onClose={onClose} wide>
      <ReviewedServerState />
      {extras.review}
      {!canEdit && list.length > 0 && <OnlyReads what="these changes" />}
      {failure !== undefined && !hasConflicts(failure) && (
        <Notice tone="danger" alert title={titleOf(failure)}>
          <p>
            <Data sentence value={errorMessage(failure.error)} />
          </p>
          {general.map((e, i) => (
            <p key={i}>
              {e.name !== null && e.type !== null && (
                <>
                  <code>
                    <Data value={e.name} /> {e.type}
                  </code>
                  :{" "}
                </>
              )}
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
          const author = conflict?.current?.updated_by ?? null;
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
                      {canEdit && (
                        <Button
                          small
                          aria-label={`Use your value of ${label}`}
                          onPress={() => {
                            drafts.put({ ...draft, base: conflict.current });
                          }}
                        >
                          Use your value
                        </Button>
                      )}
                      {canEdit && draft.value !== null && (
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
                      {author !== null && (
                        <>
                          , by <Data value={author} />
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
                  {draft.base === null && draft.value === null ? (
                    <Value value={null} />
                  ) : (
                    <Diff before={draft.base} after={draft.value} />
                  )}
                  <div className="row">
                    {canEdit && draft.value !== null && (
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
        {canEdit && <p className="muted">All of them are saved together, or none is.</p>}
        <Button onPress={onClose}>Close</Button>
        {canEdit && (
          <Button
            look="primary"
            isDisabled={list.length === 0 || open > 0}
            isPending={saving}
            onPress={onSave}
          >
            {list.length === 1 ? "Save 1 change" : `Save ${String(list.length)} changes`}
          </Button>
        )}
      </div>
    </Dialog>
  );
}

export function ChangeBadge({ draft }: { draft: Draft }) {
  // It may have been saved before the person gave it up: the change is now the way back.
  if (draft.undone || isBack(draft)) return <Badge tone="info">Back to what it was</Badge>;
  if (draft.value === null) return <Badge tone="danger">To be deleted</Badge>;
  return draft.base === null ? <Badge tone="ok">New</Badge> : <Badge tone="info">Changed</Badge>;
}
