import type { GroupCompositionWarning, GroupZoneImpact } from "../../api/types";
import { Badge } from "../../ui/Badge";
import { Data } from "../../ui/Data";
import { Notice } from "../../ui/Notice";
import { keyOf } from "../../untrusted";

const warningLabels: Record<GroupCompositionWarning["code"], string> = {
  shadowed_by_cname: "Shadowed by CNAME",
  cname_conflict_suppressed: "CNAME conflict",
  group_record_invalid: "Invalid record",
  group_weights_conflict: "Weights conflict",
};

/** Displays non-fatal Record Group composition warnings on a zone or named view. */
export function GroupWarningsNotice({
  warnings,
  title = "Record group composition warnings",
}: {
  warnings: readonly GroupCompositionWarning[] | undefined;
  title?: string;
}) {
  if (warnings === undefined || warnings.length === 0) return null;
  return (
    <Notice tone="warning" title={title}>
      <ul className="stack-tight">
        {warnings.map((w, i) => (
          <li key={`${keyOf(w.owner, w.type, w.source_group)}-${String(i)}`}>
            <Badge tone="warning">{warningLabels[w.code]}</Badge>{" "}
            <code>
              <Data value={w.owner} /> {w.type}
            </code>{" "}
            (group{" "}
            <code>
              <Data value={w.source_group} />
            </code>
            ): <Data sentence value={w.message} />
          </li>
        ))}
      </ul>
    </Notice>
  );
}

/** Displays dry-run impact preview across linked zones visible to the caller (D-0067). */
export function GroupImpactSection({
  totalCount,
  impacts,
}: {
  totalCount: number;
  impacts: readonly GroupZoneImpact[];
}) {
  const hiddenCount = Math.max(0, totalCount - impacts.length);
  const warningTotal = impacts.reduce((sum, item) => sum + item.warnings.length, 0);
  const problemTotal = impacts.reduce((sum, item) => sum + item.problems.length, 0);
  const tone = problemTotal > 0 ? "danger" : warningTotal > 0 ? "warning" : "info";
  return (
    <Notice
      tone={tone}
      title={
        totalCount === 0
          ? "Impact preview: 0 linked zones"
          : totalCount === 1
            ? "Impact preview: 1 linked zone or view"
            : `Impact preview: ${String(totalCount)} linked zones and views`
      }
    >
      <p>
        {totalCount === 0
          ? "No zones or views are currently attached to this record group."
          : hiddenCount > 0
            ? `${String(totalCount)} linked ${totalCount === 1 ? "target" : "targets"} will be recompiled (${String(impacts.length)} shown below; ${String(hiddenCount)} ${hiddenCount === 1 ? "is" : "are"} outside your access scope or beyond the preview limit of 1,000 zones).`
            : `${String(totalCount)} linked ${totalCount === 1 ? "target" : "targets"} will be recompiled when saved.`}
      </p>
      {impacts.length > 0 && (
        <ul className="stack-tight">
          {impacts.map((impact) => (
            <li key={keyOf(impact.zone, impact.view ?? "")}>
              <code>
                <Data value={impact.zone} />
              </code>
              {impact.view !== null && (
                <>
                  {" "}
                  <Badge tone="neutral">
                    view <Data value={impact.view} />
                  </Badge>
                </>
              )}
              {impact.problems.length === 0 && impact.warnings.length === 0 && (
                <span className="muted"> — no conflicts</span>
              )}
              {impact.problems.map((p, i) => (
                <p key={`p-${String(i)}`} className="field-error">
                  <Data sentence value={p.detail} />
                </p>
              ))}
              {impact.warnings.map((w, i) => (
                <p key={`w-${String(i)}`} className="row-note">
                  <Badge tone="warning">{warningLabels[w.code]}</Badge>{" "}
                  <code>
                    <Data value={w.owner} /> {w.type}
                  </code>
                  : <Data sentence value={w.message} />
                </p>
              ))}
            </li>
          ))}
        </ul>
      )}
    </Notice>
  );
}
