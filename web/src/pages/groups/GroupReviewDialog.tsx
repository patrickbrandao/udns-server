import { useEffect, useEffectEvent, useState } from "react";
import { api, ApiError, errorMessage, mayBeDone } from "../../api/client";
import { isProblem } from "../../api/problem";
import type { Finding, GroupEditResult } from "../../api/types";
import { useExtras } from "../../layout/extras";
import { ReviewedServerState } from "../../layout/StatusBanner";
import { useSession } from "../../session/context";
import { LoadError } from "../../ui/Async";
import { Button } from "../../ui/Button";
import { Data } from "../../ui/Data";
import { Dialog } from "../../ui/Dialog";
import { Diff, Value } from "../../ui/Diff";
import { Notice } from "../../ui/Notice";
import { plain } from "../../untrusted";
import {
  draftKey,
  openConflict,
  rebaseDraft,
  toGroupChange,
  type Draft,
  type Drafts,
} from "../zone/drafts";
import { OnlyReads } from "../zone/OnlyReads";
import {
  ChangeBadge,
  FindingList,
  findingTarget,
  hasConflicts,
  isValidationError,
  listSignature,
  MetadataDiff,
  MetadataSummary,
  reactivated,
  resolvedMetaOf,
  titleOf,
} from "../zone/ReviewDialog";
import { GroupImpactSection } from "./GroupWarningsNotice";

interface PlanState {
  signature: string;
  sent: Draft[];
  result?: GroupEditResult;
  error?: unknown;
}

interface GroupReviewDialogProps {
  groupName: string;
  drafts: Drafts;
  saving: boolean;
  canEdit: boolean;
  onEdit: (draft: Draft) => void;
  onSave: () => void;
  onConflict: (sent: Draft[], error: unknown) => void;
  onClose: () => void;
}

/** Previews impact (dry_run) and reviews pending Record Group changes before saving. */
export function GroupReviewDialog(props: GroupReviewDialogProps) {
  const { groupName, drafts, saving, canEdit, onEdit, onSave, onConflict, onClose } = props;
  const { list, failure } = drafts;
  const extras = useExtras();
  const { epoch } = useSession();
  const [planAttempt, setPlanAttempt] = useState(0);
  const [plan, setPlan] = useState<PlanState>();

  const open = list.filter((d) => openConflict(failure, d) !== undefined).length;
  const signature = listSignature(list);
  const failedSame = failure !== undefined && listSignature(failure.sent) === signature;
  const planEligible =
    canEdit && list.length > 0 && open === 0 && drafts.unsure.size === 0 && !failedSame;
  const shouldPlan = planEligible && !saving;

  const runPlan = useEffectEvent((sig: string, signal: AbortSignal) => {
    const sent = list;
    api.applyGroupBatch(groupName, sent.map(toGroupChange), { dryRun: true, signal }).then(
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
  }, [shouldPlan, signature, epoch, planAttempt]);

  const currentPlan = planEligible && plan?.signature === signature ? plan : undefined;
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

  const shownFailure = !planEligible ? failure : undefined;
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
    <Dialog title="Review & preview impact" onClose={onClose} wide>
      <ReviewedServerState />
      {extras.review}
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
        <Notice tone="danger" alert title="The record group would not be valid with these changes">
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
          what="the impact preview"
          error={planCheckError}
          onRetry={() => {
            setPlanAttempt((n) => n + 1);
          }}
        />
      )}
      {currentPlan?.result !== undefined && (
        <GroupImpactSection
          totalCount={currentPlan.result.impacted_zones_count}
          impacts={currentPlan.result.impacted_zones}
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
                    {draft.value === null ? (
                      <p>Delete the record set</p>
                    ) : (
                      <>
                        <Value value={draft.value} />
                        <MetadataSummary meta={resolvedMetaOf(draft)} />
                      </>
                    )}
                    <div className="row">
                      {canEdit && (
                        <Button
                          small
                          aria-label={`Use your value of ${label}`}
                          onPress={() => {
                            drafts.put(rebaseDraft(draft, conflict.current));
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
                    {conflict.current !== null && <MetadataSummary meta={conflict.current} />}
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
                  <MetadataDiff draft={draft} />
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
            {checking
              ? "Simulating impact across linked zones…"
              : "All changes are applied together and recompiled into linked zones."}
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
