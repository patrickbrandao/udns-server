import { useEffect, useEffectEvent, useState } from "react";
import { api, ApiError, errorMessage, mayBeDone } from "../../api/client";
import { isProblem } from "../../api/problem";
import type { EditResult, Finding } from "../../api/types";
import { useExtras } from "../../layout/extras";
import { ReviewedServerState } from "../../layout/StatusBanner";
import { useSession } from "../../session/context";
import { LoadError } from "../../ui/Async";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Data } from "../../ui/Data";
import { Dialog } from "../../ui/Dialog";
import { Diff, Value } from "../../ui/Diff";
import { Notice } from "../../ui/Notice";
import { keyOf, plain, type Untrusted } from "../../untrusted";
import {
  draftKey,
  isBack,
  openConflict,
  toChange,
  type Draft,
  type Drafts,
  type SaveFailure,
} from "./drafts";
import { OnlyReads } from "./OnlyReads";

function draftSignature(draft: Draft): string {
  const version = draft.base?.version ?? "";
  const value =
    draft.value === null ? "delete" : `${String(draft.value.ttl)}:${keyOf(...draft.value.records)}`;
  return `${draftKey(draft)}@${version}=${value}`;
}

function listSignature(drafts: Draft[]): string {
  return drafts.map(draftSignature).join("\n");
}

/** Key of the draft in `sent` that `finding` is about, or undefined when it is about the whole zone. */
function findingTarget(finding: Finding, sent: Draft[]): string | undefined {
  const byIndex = sent[finding.index ?? -1];
  if (byIndex !== undefined) return draftKey(byIndex);
  if (finding.name !== null && finding.type !== null) {
    const key = draftKey({ name: finding.name, type: finding.type });
    if (sent.some((d) => draftKey(d) === key)) return key;
  }
  return undefined;
}

function isValidationError(error: unknown): error is ApiError {
  return (
    error instanceof ApiError &&
    (isProblem(error.problem, "invalid_request") || isProblem(error.problem, "invalid_zone"))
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

/** Sets that become active again when the draft deletes the one that had won (specs/008). */
export function reactivated(draft: Draft): string[] {
  return draft.value === null ? (draft.base?.supersedes ?? []) : [];
}

interface PlanState {
  signature: string;
  sent: Draft[];
  result?: EditResult;
  error?: unknown;
}

interface ReviewDialogProps {
  zoneName: Untrusted;
  /** Named view being edited, or undefined for the default view. */
  view?: string | undefined;
  drafts: Drafts;
  saving: boolean;
  /** Whether the account still changes the zone. */
  canEdit: boolean;
  onEdit: (draft: Draft) => void;
  onSave: () => void;
  onConflict: (sent: Draft[], error: unknown) => void;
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

export function FindingList({ items }: { items: Finding[] }) {
  return items.map((item, i) => (
    <p key={i}>
      {item.name !== null && item.type !== null && (
        <>
          <code>
            <Data value={item.name} /> {item.type}
          </code>
          :{" "}
        </>
      )}
      <Data sentence value={item.detail} />
    </p>
  ));
}

/** Every pending change before it is saved, and what to do when the save was refused. */
export function ReviewDialog(props: ReviewDialogProps) {
  const { zoneName, view, drafts, saving, canEdit, onEdit, onSave, onConflict, onClose } = props;
  const { list, failure } = drafts;
  const extras = useExtras();
  const { epoch } = useSession();
  const [planAttempt, setPlanAttempt] = useState(0);
  const [plan, setPlan] = useState<PlanState>();

  const open = list.filter((d) => openConflict(failure, d) !== undefined).length;
  const signature = listSignature(list);
  const failedSame = failure !== undefined && listSignature(failure.sent) === signature;
  const shouldPlan =
    canEdit && !saving && list.length > 0 && open === 0 && drafts.unsure.size === 0 && !failedSame;

  const runPlan = useEffectEvent((sig: string, signal: AbortSignal) => {
    const sent = list;
    api.planBatch(zoneName, sent.map(toChange), signal, view).then(
      (result) => {
        if (!signal.aborted) setPlan({ signature: sig, sent, result });
      },
      (error: unknown) => {
        if (signal.aborted) return;
        if (error instanceof ApiError && isProblem(error.problem, "version_conflict")) {
          onConflict(sent, error);
          return;
        }
        setPlan({ signature: sig, sent, error });
      },
    );
  });

  useEffect(() => {
    if (!shouldPlan) return;
    const controller = new AbortController();
    runPlan(signature, controller.signal);
    return () => {
      controller.abort();
    };
  }, [shouldPlan, signature, view, epoch, planAttempt]);

  const currentPlan = shouldPlan && plan?.signature === signature ? plan : undefined;
  const checking = shouldPlan && currentPlan === undefined;
  const planProblems = currentPlan?.result?.problems ?? [];
  const planWarnings = currentPlan?.result?.warnings ?? [];
  const planValidation =
    currentPlan !== undefined && isValidationError(currentPlan.error)
      ? currentPlan.error
      : undefined;
  const planErrorFindings = planValidation?.problem.errors ?? [];
  const planCheckError =
    currentPlan?.error !== undefined && planValidation === undefined
      ? currentPlan.error
      : undefined;

  const shownFailure = !shouldPlan ? failure : undefined;
  const activeProblems: { sent: Draft[]; items: Finding[] } =
    shownFailure?.error instanceof ApiError
      ? { sent: shownFailure.sent, items: shownFailure.error.problem.errors ?? [] }
      : planProblems.length > 0
        ? { sent: currentPlan?.sent ?? list, items: planProblems }
        : planValidation !== undefined && currentPlan !== undefined
          ? { sent: currentPlan.sent, items: planErrorFindings }
          : { sent: list, items: [] };

  const generalFailure =
    shownFailure?.error instanceof ApiError
      ? (shownFailure.error.problem.errors ?? []).filter(
          (e) => findingTarget(e, shownFailure.sent) === undefined,
        )
      : [];
  const generalPlanProblems =
    shownFailure === undefined
      ? activeProblems.items.filter((e) => findingTarget(e, activeProblems.sent) === undefined)
      : [];
  const generalWarnings = planWarnings.filter(
    (w) => findingTarget(w, currentPlan?.sent ?? list) === undefined,
  );
  const blocked = planProblems.length > 0 || planValidation !== undefined;

  return (
    <Dialog title="Review pending changes" onClose={onClose} wide>
      <ReviewedServerState />
      {extras.review}
      {view !== undefined && (
        <p className="muted">
          View:{" "}
          <code>
            <Data value={view} />
          </code>
        </p>
      )}
      {!canEdit && list.length > 0 && <OnlyReads what="these changes" />}
      {shownFailure !== undefined && !hasConflicts(shownFailure) && (
        <Notice tone="danger" alert title={titleOf(shownFailure)}>
          <p>
            <Data sentence value={errorMessage(shownFailure.error)} />
          </p>
          <FindingList items={generalFailure} />
          {(shownFailure.unsure || mayBeDone(shownFailure.error)) && (
            <p>
              Your changes are still here. Save them again: the server refuses what changed after
              you read it, and this page then shows what it has.
            </p>
          )}
        </Notice>
      )}
      {shownFailure === undefined && blocked && (
        <Notice tone="danger" alert title="The zone would not be valid with these changes">
          {planValidation !== undefined && planErrorFindings.length === 0 && (
            <p>
              <Data sentence value={errorMessage(planValidation)} />
            </p>
          )}
          <FindingList items={generalPlanProblems} />
        </Notice>
      )}
      {planCheckError !== undefined && (
        <LoadError
          what="the check"
          error={planCheckError}
          onRetry={() => {
            setPlanAttempt((n) => n + 1);
          }}
        />
      )}
      {generalWarnings.length > 0 && (
        <Notice tone="warning" title={generalWarnings.length === 1 ? "Warning" : "Warnings"}>
          <FindingList items={generalWarnings} />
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
          {list.length > open && (
            <p>
              If other changes in this batch also changed on the server, they will appear when you
              save again.
            </p>
          )}
        </Notice>
      )}
      {list.length === 0 && <p>There are no pending changes.</p>}
      <ul className="review">
        {list.map((draft) => {
          const key = draftKey(draft);
          const conflict = openConflict(failure, draft);
          const problems = activeProblems.items.filter(
            (e) => findingTarget(e, activeProblems.sent) === key,
          );
          const warnings = planWarnings.filter(
            (w) => findingTarget(w, currentPlan?.sent ?? list) === key,
          );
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
              {warnings.map((w, i) => (
                <p key={i} className="row-note">
                  <Data sentence value={w.detail} />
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
        {canEdit && (
          <p className="muted" role={checking ? "status" : undefined}>
            {checking ? "Checking changes…" : "All of them are saved together, or none is."}
          </p>
        )}
        <Button onPress={onClose}>Close</Button>
        {canEdit && (
          <Button
            look="primary"
            isDisabled={list.length === 0 || open > 0 || blocked}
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
