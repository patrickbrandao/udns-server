import { useEffect, useRef, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import {
  api,
  ApiError,
  currentGenerateRule,
  errorMessage,
  fieldError,
  mayBeDone,
} from "../../api/client";
import { isProblem } from "../../api/problem";
import type {
  GenerateMode,
  GenerateOverrideMode,
  GeneratePreviewResult,
  GeneratePreviewRRset,
  GeneratePreviewSource,
  GenerateRule,
  GenerateRuleCreateResult,
  GenerateRuleInput,
  GenerateRuleStatus,
  GenerateSampleRecord,
  GenerateWarning,
  GenerateWarningCode,
  Zone,
} from "../../api/types";
import { canonicalCidr, parseIPv4, parseIPv6 } from "../../dns/ip";
import { relative } from "../../dns/names";
import { canonicalType, ttlError, viewForbiddenTypes } from "../../dns/records";
import { unsureOf, useAction } from "../../hooks/useAction";
import { useEdits } from "../../hooks/useEdits";
import { useResource } from "../../hooks/useResource";
import { effectiveViewRole, zoneCapabilities } from "../../layout/access";
import { ChangeError, ResourceView } from "../../ui/Async";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { ConfirmDialog } from "../../ui/ConfirmDialog";
import { Data } from "../../ui/Data";
import { Dialog } from "../../ui/Dialog";
import { Checkbox, Radios, SelectField, TextAreaField, TextField } from "../../ui/fields";
import { Notice } from "../../ui/Notice";
import { useNotify } from "../../ui/notifications";
import { Cell, HeaderCell, Row, Table } from "../../ui/Table";
import { useUnsaved } from "../../ui/unsaved";
import { exact, keyOf, plain, raw, type Untrusted } from "../../untrusted";
import { loadAllZones } from "../keys/context";
import { useZone } from "./context";
import { OnlyReads } from "./OnlyReads";
import { zonePath } from "./path";

const rangeTypes = [
  "PTR",
  "A",
  "AAAA",
  "CNAME",
  "DNAME",
  "TXT",
  "NS",
  "MX",
  "SRV",
  "CAA",
  "HINFO",
  "SSHFP",
] as const;
const cidrTypes = ["PTR", "A", "AAAA"] as const;
const simulatorTypes = [
  { value: "", label: "Auto (default)" },
  { value: "PTR", label: "PTR" },
  { value: "A", label: "A" },
  { value: "AAAA", label: "AAAA" },
  { value: "CNAME", label: "CNAME" },
  { value: "DNAME", label: "DNAME" },
  { value: "TXT", label: "TXT" },
  { value: "NS", label: "NS" },
  { value: "MX", label: "MX" },
  { value: "SRV", label: "SRV" },
  { value: "CAA", label: "CAA" },
  { value: "ANY", label: "ANY" },
] as const;

const warningLabels: Record<GenerateWarningCode, string> = {
  generate_dnssec_rsa: "DNSSEC RSA performance",
  generate_dnssec_nsec3_white_lies: "RFC 4470 NSEC active",
  generate_xfr_not_expanded: "Not expanded in XFR",
  generate_xfr_expand_limit: "XFR expand limit exceeded",
  generate_paired_target_unavailable: "Paired target unavailable",
  generate_rule_invalid: "Invalid rule",
};

const statusTone: Record<GenerateRuleStatus, "ok" | "neutral" | "warning"> = {
  active: "ok",
  disabled: "neutral",
  suspended: "warning",
};

const statusLabel: Record<GenerateRuleStatus, string> = {
  active: "Active",
  disabled: "Disabled",
  suspended: "Suspended",
};

function sourceBadge(
  source: GeneratePreviewSource,
  overrideActive: boolean,
): { tone: "ok" | "info" | "warning" | "neutral"; label: string } {
  switch (source) {
    case "explicit":
      return overrideActive
        ? { tone: "info", label: "Explicit override" }
        : { tone: "ok", label: "Explicit record" };
    case "generate":
      return { tone: "ok", label: "$GENERATE" };
    case "auto_ptr":
      return { tone: "ok", label: "Auto-PTR" };
    case "wildcard":
      return { tone: "neutral", label: "Wildcard" };
    case "ent":
      return { tone: "neutral", label: "ENT" };
    case "nxdomain":
      return { tone: "warning", label: "NXDOMAIN" };
  }
}

function isReverseZone(zoneName: string): boolean {
  const low = zoneName.toLowerCase().replace(/\.$/, "");
  return (
    low === "in-addr.arpa" ||
    low.endsWith(".in-addr.arpa") ||
    low === "ip6.arpa" ||
    low.endsWith(".ip6.arpa")
  );
}

function formatRangeSize(count: number, isExact: boolean): string {
  const formatted = count.toLocaleString("en-US");
  if (!isExact) return `More than ${formatted} entries`;
  return count === 1 ? "1 entry" : `${formatted} entries`;
}

function generateHref(zone: Untrusted, view?: string | null): string {
  const base = zonePath(zone, "generate");
  return view !== undefined && view !== null && view !== ""
    ? `${base}?view=${encodeURIComponent(view)}`
    : base;
}

/** Operational warnings for dynamic $GENERATE / Auto-PTR synthesis (shared with DnssecPage). */
export function GenerateWarningsNotice({
  warnings,
  title,
}: {
  warnings: readonly GenerateWarning[] | undefined;
  title?: string;
}) {
  if (warnings === undefined || warnings.length === 0) return null;
  const heading =
    title ??
    (warnings.length === 1
      ? "1 $GENERATE warning"
      : `${String(warnings.length)} $GENERATE warnings`);
  return (
    <Notice tone="warning" title={heading}>
      <ul className="stack-tight">
        {warnings.map((w, i) => (
          <li key={`${w.code}-${w.rule_id ?? ""}-${String(i)}`}>
            <Badge tone="warning">{warningLabels[w.code]}</Badge>{" "}
            <Data sentence value={w.message} />
          </li>
        ))}
      </ul>
    </Notice>
  );
}

/** Dynamic $GENERATE rules, live preview, and IP/FQDN lookup simulator for a primary zone. */
export function GeneratePage() {
  const { zone, reload, hasDefaultView, firstAllowedView, canManageGenerate } = useZone();
  const [params, setParams] = useSearchParams();
  const notify = useNotify();
  const [creating, setCreating] = useState(false);
  const [editing, setEditing] = useState<GenerateRule>();
  const [deleting, setDeleting] = useState<GenerateRule>();

  const rawView = (params.get("view") ?? "").trim();
  const ruleParam = (params.get("rule") ?? "").trim();
  const testParam = (params.get("test") ?? "").trim();
  const matchedRuleRef = useRef<HTMLTableRowElement | null>(null);
  const scrolledRuleRef = useRef("");
  const view = !hasDefaultView && rawView === "" ? firstAllowedView : rawView;
  useEffect(() => {
    if (!hasDefaultView && rawView === "" && firstAllowedView !== "") {
      setParams(
        (previous) => {
          const next = new URLSearchParams(previous);
          next.set("view", firstAllowedView);
          return next;
        },
        { replace: true },
      );
    }
  }, [hasDefaultView, rawView, firstAllowedView, setParams]);

  const namedView = view !== "";
  const isPrimary = zone.kind === "primary";
  const noAccessibleViews = !hasDefaultView && view === "";

  const viewsResource = useResource(`views/${keyOf(zone.name)}`, (signal) =>
    api.listViews(zone.name, signal),
  );
  const namedViews = viewsResource.data
    ? [...viewsResource.data.items].sort(
        (a, b) => a.priority - b.priority || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0),
      )
    : [];
  const activeViewInfo = namedView ? namedViews.find((v) => v.name === view) : undefined;
  const activeRole = effectiveViewRole(zone, view, activeViewInfo?.role);
  const canEditView = isPrimary && (activeRole === "editor" || activeRole === "zone_admin");
  const canEditGenerate = canEditView && canManageGenerate;

  const resource = useResource(
    !isPrimary || noAccessibleViews
      ? `generate/${keyOf(zone.name)}/skip`
      : `generate/${keyOf(zone.name)}/${keyOf(view)}`,
    (signal) =>
      !isPrimary || noAccessibleViews
        ? Promise.resolve({ items: [], warnings: [] })
        : api.listGenerateRules(zone.name, namedView ? view : undefined, signal),
  );

  const missingView =
    namedView &&
    resource.error instanceof ApiError &&
    (resource.error.status === 404 || resource.error.status === 400);

  const changeView = (next: string) => {
    if (next === view) return;
    setCreating(false);
    setEditing(undefined);
    setDeleting(undefined);
    setParams(
      (previous) => {
        const updated = new URLSearchParams(previous);
        if (next === "") updated.delete("view");
        else updated.set("view", next);
        return updated;
      },
      { replace: true },
    );
  };

  const afterChange = () => {
    resource.reload();
    reload();
    if (namedView) viewsResource.reload();
  };

  const editingRule =
    editing === undefined
      ? undefined
      : (resource.data?.items.find((r) => !r.inherited_pair && r.id === editing.id) ?? editing);

  useEffect(() => {
    if (ruleParam === "" || matchedRuleRef.current === null) return;
    const token = `${keyOf(zone.name)}\0${view}\0${ruleParam}`;
    if (scrolledRuleRef.current === token) return;
    scrolledRuleRef.current = token;
    if (typeof matchedRuleRef.current.scrollIntoView === "function") {
      matchedRuleRef.current.scrollIntoView({ block: "center" });
    }
  }, [resource.data, ruleParam, view, zone.name]);

  if (!isPrimary) {
    return (
      <Notice tone="info" title="Dynamic $GENERATE rules only apply to primary zones">
        <p>
          {zone.kind === "catalog"
            ? "Catalog zones do not synthesize dynamic $GENERATE records."
            : "Secondary zones serve transferred records verbatim and cannot define local $GENERATE rules."}
        </p>
      </Notice>
    );
  }

  return (
    <div className="stack-wide">
      <div className="toolbar">
        <div className="toolbar-filters">
          {(namedViews.length > 0 || namedView) && (
            <SelectField
              label="View"
              value={view}
              options={[
                ...(hasDefaultView ? [{ value: "", label: "Default" }] : []),
                ...namedViews.map((v) => ({
                  value: v.name,
                  label: `${v.name} (priority ${String(v.priority)})`,
                })),
              ]}
              onChange={changeView}
            />
          )}
          <p className="toolbar-text">
            Dynamic <code>$GENERATE</code> rules synthesize records on demand in O(1) without
            populating the zone. Explicit records always take precedence without duplicates, and
            rules can link forward and reverse zones automatically.
          </p>
        </div>
        {canEditGenerate && !missingView && !noAccessibleViews && (
          <Button
            look="primary"
            onPress={() => {
              setCreating(true);
            }}
          >
            New rule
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
            {hasDefaultView ? (
              <Button
                small
                look="primary"
                onPress={() => {
                  changeView("");
                }}
              >
                Switch to Default view
              </Button>
            ) : (
              firstAllowedView !== "" && (
                <Button
                  small
                  look="primary"
                  onPress={() => {
                    changeView(firstAllowedView);
                  }}
                >
                  Switch to <Data value={firstAllowedView} />
                </Button>
              )
            )}
            <Link className="button button-plain button-small" to={zonePath(zone.name, "views")}>
              Manage views
            </Link>
          </div>
        </Notice>
      )}

      {!missingView && noAccessibleViews && (
        <div className="empty">
          <p>No accessible views are configured for your account in this zone.</p>
        </div>
      )}

      {!missingView && !noAccessibleViews && (
        <>
          <ResourceView what="$GENERATE rules" resource={resource}>
            {({ items, warnings }) => (
              <div className="stack">
                <GenerateWarningsNotice warnings={warnings} />
                {items.length === 0 ? (
                  <div className="empty">
                    <p>
                      No dynamic <code>$GENERATE</code> rules are configured on this{" "}
                      {namedView ? "view" : "zone"}.
                    </p>
                  </div>
                ) : (
                  <Table
                    label="$GENERATE rules"
                    columns={[
                      "Priority",
                      "Mode",
                      "Rule",
                      "Type",
                      "Link",
                      "Status",
                      ...(canEditGenerate ? ["Actions"] : []),
                    ]}
                  >
                    {items.map((rule) => {
                      const matched = ruleParam !== "" && rule.id === ruleParam;
                      return (
                        <Row
                          key={`${rule.inherited_pair ? "pair" : "own"}-${rule.id}`}
                          highlighted={matched}
                          rowRef={matched ? matchedRuleRef : undefined}
                        >
                          <HeaderCell className="code cell-short">
                            {rule.priority}
                            {matched && (
                              <>
                                {" "}
                                <Badge tone="info">Matched</Badge>
                              </>
                            )}
                          </HeaderCell>
                          <Cell label="Mode">
                            {rule.mode === "cidr" ? "CIDR" : "BIND range"}
                            {rule.inherited_pair && (
                              <>
                                {" "}
                                <Badge tone="info">Inherited pair</Badge>
                              </>
                            )}
                          </Cell>
                          <Cell label="Rule">
                            {rule.directive !== undefined && raw(rule.directive) !== raw("") ? (
                              <code>
                                <Data value={rule.directive} />
                              </code>
                            ) : rule.mode === "cidr" ? (
                              <code>
                                {rule.cidr} → <Data value={rule.template ?? ""} />
                              </code>
                            ) : (
                              <code>
                                {rule.start}-{rule.stop} <Data value={rule.lhs ?? ""} /> →{" "}
                                <Data value={rule.rhs ?? ""} />
                              </code>
                            )}
                            <p className="row-note muted">
                              {formatRangeSize(rule.range_count, rule.range_exact)} · TTL {rule.ttl}
                              s{rule.override_mode === "owner" && " · Override: owner"}
                              {rule.expand_in_xfr && " · Expand in XFR"}
                            </p>
                            {rule.comment !== undefined &&
                              rule.comment !== null &&
                              raw(rule.comment) !== raw("") && (
                                <p className="row-note">
                                  Comment: <Data value={rule.comment} />
                                </p>
                              )}
                          </Cell>
                          <Cell label="Type" className="code cell-short">
                            {rule.type}
                          </Cell>
                          <Cell label="Link">
                            {rule.inherited_pair ? (
                              <>
                                <Badge tone="neutral">Read-only pair</Badge>
                                <p className="row-note">
                                  {rule.source_zone !== undefined && rule.source_zone !== null ? (
                                    <>
                                      From{" "}
                                      <Link
                                        className="code"
                                        to={generateHref(rule.source_zone, rule.source_view)}
                                      >
                                        <Data value={rule.source_zone} />
                                      </Link>
                                      {rule.source_view !== undefined &&
                                        rule.source_view !== null && (
                                          <>
                                            {" "}
                                            <span className="muted">(view {rule.source_view})</span>
                                          </>
                                        )}
                                    </>
                                  ) : (
                                    <span className="muted">From another zone (read-only)</span>
                                  )}
                                </p>
                              </>
                            ) : rule.linked_pair ? (
                              <>
                                <Badge tone="info">Linked pair</Badge>
                                {rule.linked_zone !== undefined && rule.linked_zone !== null && (
                                  <p className="row-note">
                                    <Link
                                      className="code"
                                      to={generateHref(rule.linked_zone, rule.linked_view)}
                                    >
                                      <Data value={rule.linked_zone} />
                                    </Link>
                                    {rule.linked_view !== undefined &&
                                      rule.linked_view !== null && (
                                        <>
                                          {" "}
                                          <span className="muted">(view {rule.linked_view})</span>
                                        </>
                                      )}
                                  </p>
                                )}
                                {!rule.suppress_paired_override && (
                                  <p className="row-note muted">Keeps paired record on override</p>
                                )}
                              </>
                            ) : (
                              <span className="muted">Single zone</span>
                            )}
                          </Cell>
                          <Cell label="Status">
                            <Badge tone={statusTone[rule.status]}>{statusLabel[rule.status]}</Badge>
                            {rule.warning !== undefined &&
                              rule.warning !== null &&
                              raw(rule.warning) !== raw("") && (
                                <p className="row-note">
                                  <Data sentence value={rule.warning} />
                                </p>
                              )}
                          </Cell>
                          {canEditGenerate && (
                            <Cell className="cell-actions">
                              {rule.inherited_pair ? (
                                <span className="muted">Read-only</span>
                              ) : (
                                <>
                                  <Button
                                    small
                                    aria-label={`Edit generate rule ${rule.id}`}
                                    onPress={() => {
                                      setEditing(rule);
                                    }}
                                  >
                                    Edit
                                  </Button>
                                  <Button
                                    small
                                    aria-label={`Delete generate rule ${rule.id}`}
                                    onPress={() => {
                                      setDeleting(rule);
                                    }}
                                  >
                                    Delete
                                  </Button>
                                </>
                              )}
                            </Cell>
                          )}
                        </Row>
                      );
                    })}
                  </Table>
                )}
              </div>
            )}
          </ResourceView>

          <GenerateSimulator
            key={`${view}\0${testParam}`}
            zone={zone}
            view={namedView ? view : undefined}
            canEditView={canEditView}
            initialTest={testParam}
          />
        </>
      )}

      {creating && (
        <GenerateRuleDialog
          zone={zone}
          view={namedView ? view : undefined}
          existingIds={
            new Set((resource.data?.items ?? []).filter((r) => !r.inherited_pair).map((r) => r.id))
          }
          canEdit={canEditGenerate}
          onReload={afterChange}
          onClose={() => {
            setCreating(false);
          }}
          onAlreadyCreated={() => {
            setCreating(false);
            notify("The rule was already created.");
            afterChange();
          }}
          onSaved={(saved) => {
            setCreating(false);
            notify(
              <>
                $GENERATE rule created ({formatRangeSize(saved.range_count, saved.range_exact)}).
              </>,
            );
            afterChange();
          }}
        />
      )}

      {editingRule !== undefined && (
        <GenerateRuleDialog
          key={editingRule.id}
          zone={zone}
          view={namedView ? view : undefined}
          rule={editingRule}
          canEdit={canEditGenerate}
          onReload={afterChange}
          onClose={() => {
            setEditing(undefined);
          }}
          onSaved={() => {
            setEditing(undefined);
            notify("$GENERATE rule saved.");
            afterChange();
          }}
        />
      )}

      {deleting !== undefined && (
        <ConfirmDialog
          title="Delete $GENERATE rule"
          action="Delete rule"
          failure="Could not delete the rule"
          allowed={canEditGenerate}
          onClose={() => {
            setDeleting(undefined);
          }}
          onRead={afterChange}
          onConfirm={async () => {
            await api.deleteGenerateRule(
              zone.name,
              deleting.id,
              deleting.version,
              namedView ? view : undefined,
            );
            setDeleting(undefined);
            notify("$GENERATE rule deleted.");
            afterChange();
          }}
        >
          <p>
            Delete this dynamic <code>$GENERATE</code> rule from{" "}
            <code>
              <Data value={zone.name} />
            </code>
            {namedView && (
              <>
                {" "}
                (view <code>{view}</code>)
              </>
            )}
            ?
          </p>
          {deleting.directive !== undefined && raw(deleting.directive) !== raw("") && (
            <p>
              <code>
                <Data value={deleting.directive} />
              </code>
            </p>
          )}
          {deleting.linked_pair && (
            <p>Any paired synthesis inherited by the complementary zone will also stop.</p>
          )}
        </ConfirmDialog>
      )}
    </div>
  );
}

function GenerateSimulator({
  zone,
  view,
  canEditView,
  initialTest = "",
}: {
  zone: Zone;
  view: string | undefined;
  canEditView: boolean;
  initialTest?: string;
}) {
  const navigate = useNavigate();
  const [queryInput, setQueryInput] = useState(initialTest);
  const [queryType, setQueryType] = useState("");
  const [localError, setLocalError] = useState<string>();
  const [autoError, setAutoError] = useState<unknown>();
  const [result, setResult] = useState<GeneratePreviewResult>();
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    const trimmed = initialTest.trim();
    if (trimmed === "") {
      return () => {
        abortRef.current?.abort();
        abortRef.current = null;
      };
    }
    const controller = new AbortController();
    abortRef.current?.abort();
    abortRef.current = controller;
    const isIp = parseIPv4(trimmed) !== undefined || parseIPv6(trimmed) !== undefined;
    const req = isIp ? { ip: trimmed } : { qname: trimmed };
    api.previewGenerateRule(zone.name, req, view, controller.signal).then(
      (res) => {
        if (!controller.signal.aborted) {
          setAutoError(undefined);
          setResult(res);
        }
      },
      (err: unknown) => {
        if (!controller.signal.aborted) {
          setAutoError(err);
        }
      },
    );
    return () => {
      controller.abort();
      if (abortRef.current === controller) abortRef.current = null;
    };
  }, [initialTest, zone.name, view]);

  const reverse = isReverseZone(exact(zone.name));

  const simulate = useAction(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setAutoError(undefined);
    const trimmed = queryInput.trim();
    const isIp = parseIPv4(trimmed) !== undefined || parseIPv6(trimmed) !== undefined;
    const req = {
      ...(isIp ? { ip: trimmed } : { qname: trimmed }),
      ...(queryType !== "" ? { type: queryType } : {}),
    };
    const res = await api.previewGenerateRule(zone.name, req, view, controller.signal);
    if (!controller.signal.aborted) {
      setResult(res);
    }
  });

  const handleOverride = (res: GeneratePreviewResult) => {
    if (res.qname === undefined || res.qname === null) return;
    const zoneStr = exact(zone.name);
    const fullQname = exact(res.qname);
    const relName = relative(fullQname, zoneStr) ?? fullQname;
    const firstSet = res.rrsets[0];
    const rrType = firstSet?.type ?? res.type ?? (reverse ? "PTR" : "A");
    const search = new URLSearchParams();
    if (view !== undefined && view !== "") search.set("view", view);
    search.set("override_name", relName);
    search.set("override_type", rrType);
    if (firstSet !== undefined) {
      search.set("override_ttl", String(firstSet.ttl));
      const firstRec = firstSet.records[0];
      if (firstRec !== undefined) {
        search.set("override_value", exact(firstRec));
      }
    }
    void navigate(`${zonePath(zone.name)}?${search.toString()}`);
  };

  const simError = simulate.error ?? autoError;
  const simFieldError = localError ?? fieldError(simError, "qname") ?? fieldError(simError, "ip");

  return (
    <section className="card stack" aria-labelledby="generate-simulator">
      <h2 id="generate-simulator">Test IP or FQDN</h2>
      <p className="muted">
        Simulate authoritative lookup precedence for an IP address or domain name to see whether{" "}
        <code>$GENERATE</code>, <code>Auto-PTR</code>, an explicit override, a wildcard, or{" "}
        <code>NXDOMAIN</code> answers.
      </p>
      <form
        noValidate
        className="inline-form"
        onSubmit={(e) => {
          e.preventDefault();
          if (queryInput.trim() === "") {
            setLocalError("Enter an IP address, relative name, or FQDN to test.");
            return;
          }
          setLocalError(undefined);
          simulate.run();
        }}
      >
        <TextField
          code
          label="IP address or FQDN"
          placeholder={reverse ? "192.0.2.42 or 42" : "host-42 or 192.0.2.42"}
          value={queryInput}
          error={simFieldError}
          onChange={(v) => {
            setQueryInput(v);
            if (localError !== undefined) setLocalError(undefined);
          }}
        />
        <SelectField
          label="Record type"
          value={queryType}
          options={simulatorTypes}
          error={fieldError(simulate.error, "type")}
          onChange={setQueryType}
        />
        <Button type="submit" look="primary" isPending={simulate.pending}>
          Test
        </Button>
      </form>

      {simError !== undefined && simFieldError === undefined && (
        <Notice tone="danger" alert title="Could not simulate lookup">
          <p>
            <Data sentence value={errorMessage(simError)} />
          </p>
        </Notice>
      )}

      {result !== undefined && (
        <div className="stack" role="region" aria-label="Simulation result">
          <div className="row">
            {(() => {
              const badge = sourceBadge(result.source, result.override_active);
              return <Badge tone={badge.tone}>{badge.label}</Badge>;
            })()}
            {result.nodata && <Badge tone="neutral">NODATA</Badge>}
            {result.override_active && <Badge tone="info">Override active</Badge>}
            {result.paired_override_suppressed && (
              <Badge tone="warning">Suppressed by paired override</Badge>
            )}
            {result.inherited_pair && <Badge tone="neutral">Inherited pair</Badge>}
            {result.qname !== undefined && result.qname !== null && (
              <span className="code">
                <Data value={result.qname} />
                {result.type !== undefined && result.type !== null && ` (${result.type})`}
              </span>
            )}
          </div>

          {result.rrsets.length > 0 ? (
            <PreviewRRsetList rrsets={result.rrsets} />
          ) : (
            <p className="muted">
              {result.paired_override_suppressed
                ? "Synthetic answer suppressed because the paired zone has a conflicting explicit override."
                : result.nodata
                  ? "Name exists, but has no records of the requested type (NOERROR/NODATA)."
                  : "No matching record or rule (NXDOMAIN)."}
            </p>
          )}

          {(() => {
            const overrideType = result.rrsets[0]?.type ?? result.type ?? (reverse ? "PTR" : "A");
            const canOfferOverride =
              canEditView &&
              (result.source === "generate" || result.source === "auto_ptr") &&
              result.qname !== undefined &&
              result.qname !== null &&
              overrideType !== "SOA" &&
              (view === undefined || !viewForbiddenTypes.has(overrideType));
            if (!canOfferOverride) return null;
            return (
              <div className="row">
                <Button
                  look="primary"
                  small
                  onPress={() => {
                    handleOverride(result);
                  }}
                >
                  Create explicit override
                </Button>
                <span className="muted">
                  Opens the Records form pre-filled to replace this dynamic answer.
                </span>
              </div>
            );
          })()}

          {result.paired_preview !== undefined && result.paired_preview !== null && (
            <div className="card stack-tight">
              <div className="row">
                <strong>Paired zone:</strong>{" "}
                <Link
                  className="code"
                  to={generateHref(result.paired_preview.zone, result.paired_preview.view)}
                >
                  <Data value={result.paired_preview.zone} />
                </Link>
                {result.paired_preview.view !== undefined &&
                  result.paired_preview.view !== null && (
                    <span className="muted">(view {result.paired_preview.view})</span>
                  )}
                {(() => {
                  const pb = sourceBadge(
                    result.paired_preview.source,
                    result.paired_preview.override_active,
                  );
                  return <Badge tone={pb.tone}>{pb.label}</Badge>;
                })()}
                {result.paired_preview.nodata && <Badge tone="neutral">NODATA</Badge>}
                {result.paired_preview.override_active && (
                  <Badge tone="info">Override active</Badge>
                )}
              </div>
              <p className="code">
                <Data value={result.paired_preview.qname} />
                {result.paired_preview.type !== undefined &&
                  result.paired_preview.type !== null &&
                  ` (${result.paired_preview.type})`}
              </p>
              {result.paired_preview.rrsets.length > 0 ? (
                <PreviewRRsetList rrsets={result.paired_preview.rrsets} />
              ) : (
                <p className="muted">
                  {result.paired_preview.nodata
                    ? "Paired name exists without records of that type (NODATA)."
                    : "Paired name does not answer (NXDOMAIN)."}
                </p>
              )}
            </div>
          )}
        </div>
      )}
    </section>
  );
}

function PreviewRRsetList({ rrsets }: { rrsets: readonly GeneratePreviewRRset[] }) {
  return (
    <ul className="code-list">
      {rrsets.map((rr, i) => (
        <li key={`${keyOf(rr.name)}-${rr.type}-${String(i)}`}>
          <Data value={rr.name} /> {rr.ttl} IN {rr.type}{" "}
          {rr.records.map((rec, j) => (
            <span key={`${keyOf(rec)}-${String(j)}`}>
              {j > 0 && ", "}
              <Data value={rec} />
            </span>
          ))}
        </li>
      ))}
    </ul>
  );
}

interface RuleFormValues {
  mode: GenerateMode;
  useRawDirective: boolean;
  directive: string;
  start: string;
  stop: string;
  step: string;
  lhs: string;
  type: string;
  ttl: string;
  rhs: string;
  cidr: string;
  template: string;
  separator: string;
  linkedPair: boolean;
  linkedZone: string;
  linkedView: string;
  suppressPairedOverride: boolean;
  overrideMode: GenerateOverrideMode;
  expandInXfr: boolean;
  priority: string;
  disabled: boolean;
  comment: string;
}

function defaultRuleValues(reverse: boolean): RuleFormValues {
  return {
    mode: "range",
    useRawDirective: false,
    directive: "",
    start: "1",
    stop: "254",
    step: "1",
    lhs: reverse ? "$" : "host-$",
    type: reverse ? "PTR" : "A",
    ttl: "3600",
    rhs: "",
    cidr: "",
    template: "",
    separator: "-",
    linkedPair: false,
    linkedZone: "",
    linkedView: "",
    suppressPairedOverride: true,
    overrideMode: "rrtype",
    expandInXfr: false,
    priority: "0",
    disabled: false,
    comment: "",
  };
}

function ruleValuesOf(rule: GenerateRule | undefined, reverse: boolean): RuleFormValues {
  if (rule === undefined) return defaultRuleValues(reverse);
  const rawDirective =
    rule.mode === "range" && rule.directive !== undefined ? exact(rule.directive) : "";
  return {
    mode: rule.mode,
    useRawDirective: false,
    directive: rawDirective,
    start: rule.start === undefined ? "1" : String(rule.start),
    stop: rule.stop === undefined ? "254" : String(rule.stop),
    step: rule.step === undefined ? "1" : String(rule.step),
    lhs: rule.lhs === undefined ? "" : exact(rule.lhs),
    type: rule.type,
    ttl: String(rule.ttl),
    rhs: rule.rhs === undefined ? "" : exact(rule.rhs),
    cidr: rule.cidr ?? "",
    template: rule.template === undefined ? "" : exact(rule.template),
    separator: rule.separator === undefined ? "-" : exact(rule.separator),
    linkedPair: rule.linked_pair,
    linkedZone:
      rule.linked_zone === undefined || rule.linked_zone === null ? "" : exact(rule.linked_zone),
    linkedView: rule.linked_view ?? "",
    suppressPairedOverride: rule.suppress_paired_override,
    overrideMode: rule.override_mode,
    expandInXfr: rule.expand_in_xfr,
    priority: String(rule.priority),
    disabled: rule.disabled,
    comment: rule.comment === undefined || rule.comment === null ? "" : exact(rule.comment),
  };
}

const emptyRuleRead = {};

function matchesGenerateRule(rule: GenerateRule, values: RuleFormValues): boolean {
  if (rule.inherited_pair) return false;
  if (rule.priority !== Number(values.priority.trim())) return false;
  if (rule.disabled !== values.disabled) return false;
  if (rule.linked_pair !== values.linkedPair) return false;
  if (values.mode === "range" && values.useRawDirective) {
    const dir = rule.directive === undefined ? "" : exact(rule.directive).trim().toLowerCase();
    return dir === values.directive.trim().toLowerCase();
  }
  const type = canonicalType(values.type);
  const ttl = Number(values.ttl);
  if (values.mode === "cidr") {
    return (
      rule.mode === "cidr" &&
      rule.type === type &&
      rule.ttl === ttl &&
      (rule.cidr ?? "") === (canonicalCidr(values.cidr) ?? values.cidr.trim()) &&
      (rule.template === undefined ? "" : exact(rule.template)) === values.template.trim()
    );
  }
  const step = values.step.trim() === "" ? 1 : Number(values.step.trim());
  return (
    rule.mode === "range" &&
    rule.type === type &&
    rule.ttl === ttl &&
    rule.start === Number(values.start.trim()) &&
    rule.stop === Number(values.stop.trim()) &&
    (rule.step ?? 1) === step &&
    (rule.lhs === undefined ? "" : exact(rule.lhs)) === values.lhs.trim() &&
    (rule.rhs === undefined ? "" : exact(rule.rhs)) === values.rhs.trim()
  );
}

function GenerateRuleDialog({
  zone,
  view,
  rule,
  existingIds,
  canEdit,
  onSaved,
  onAlreadyCreated,
  onReload,
  onClose,
}: {
  zone: Zone;
  view: string | undefined;
  rule?: GenerateRule;
  existingIds?: ReadonlySet<string>;
  canEdit: boolean;
  onSaved: (saved: GenerateRule) => void;
  onAlreadyCreated?: () => void;
  onReload: () => void;
  onClose: () => void;
}) {
  const reverse = isReverseZone(exact(zone.name));
  const [base, setBase] = useState(rule);
  const [initialIds] = useState(() => new Set(existingIds ?? []));
  const [pendingResync, setPendingResync] = useState(false);
  const [localErrors, setLocalErrors] = useState<Record<string, string>>({});
  const [previewResult, setPreviewResult] = useState<GenerateRuleCreateResult>();
  const [previewError, setPreviewError] = useState<unknown>();
  const [previewPending, setPreviewPending] = useState(false);
  const previewAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      previewAbortRef.current?.abort();
      previewAbortRef.current = null;
    };
  }, []);

  const editing = base !== undefined;
  const edits = useEdits(ruleValuesOf(base, reverse), base ?? emptyRuleRead);
  const { values, set, changes, isDisputed } = edits;

  const zonesResource = useResource(
    values.linkedPair ? "generate-linked-zones" : "generate-linked-zones/off",
    (signal) => (values.linkedPair ? loadAllZones(signal) : Promise.resolve<Zone[]>([])),
  );
  const ownZoneLower = exact(zone.name).toLowerCase();
  const editableLinkedZones = (zonesResource.data ?? [])
    .filter(
      (z) =>
        z.kind === "primary" &&
        !z.disabled &&
        exact(z.name).toLowerCase() !== ownZoneLower &&
        zoneCapabilities(z).manage_generate &&
        (z.role === "administrator" || z.role === "zone_admin" || z.role === "editor"),
    )
    .map((z) => ({ value: exact(z.name), label: plain(z.name) }))
    .sort((a, b) => (a.value < b.value ? -1 : a.value > b.value ? 1 : 0));
  const linkedZoneOptions =
    values.linkedZone !== "" && !editableLinkedZones.some((z) => z.value === values.linkedZone)
      ? [
          ...editableLinkedZones,
          {
            value: values.linkedZone,
            label: zonesResource.loading
              ? plain(values.linkedZone)
              : `${plain(values.linkedZone)} (current)`,
          },
        ]
      : editableLinkedZones;

  const rangeTypeOptions =
    values.type !== "" && !rangeTypes.includes(values.type as (typeof rangeTypes)[number])
      ? [...rangeTypes, values.type]
      : rangeTypes;
  const cidrTypeOptions =
    values.type !== "" && !cidrTypes.includes(values.type as (typeof cidrTypes)[number])
      ? [...cidrTypes, values.type]
      : cidrTypes;

  const dirty = Object.keys(changes).length > 0;
  const { guard } = useUnsaved(
    dirty
      ? editing
        ? `Changes to $GENERATE rule ${base.id}`
        : "The new $GENERATE rule"
      : undefined,
  );

  const clearLocal = (field: string) => {
    setLocalErrors((prev) =>
      field in prev ? Object.fromEntries(Object.entries(prev).filter(([k]) => k !== field)) : prev,
    );
  };

  const cancelLivePreview = () => {
    previewAbortRef.current?.abort();
    previewAbortRef.current = null;
    setPreviewPending(false);
  };

  const updateField = <K extends keyof RuleFormValues>(field: K, value: RuleFormValues[K]) => {
    cancelLivePreview();
    set(field, value);
    clearLocal(field);
    setPreviewResult(undefined);
    setPreviewError(undefined);
  };

  const buildPayload = (): { payload?: GenerateRuleInput; errors: Record<string, string> } => {
    const errors: Record<string, string> = {};
    const prioStr = values.priority.trim();
    const prio = Number(prioStr);
    if (!/^-?\d+$/.test(prioStr) || !Number.isInteger(prio) || prio < -1000000 || prio > 1000000) {
      errors.priority = "Priority must be a whole number from -1000000 to 1000000.";
    }
    const common: GenerateRuleInput = {
      priority: Number.isInteger(prio) ? prio : 0,
      disabled: values.disabled,
      comment: values.comment.trim() === "" ? null : values.comment.trim(),
      linked_pair: values.linkedPair,
      ...(values.linkedPair
        ? {
            linked_zone: values.linkedZone.trim() === "" ? null : values.linkedZone.trim(),
            linked_view: values.linkedView.trim() === "" ? null : values.linkedView.trim(),
          }
        : { linked_zone: null, linked_view: null }),
      suppress_paired_override: values.suppressPairedOverride,
      override_mode: values.overrideMode,
      expand_in_xfr: values.expandInXfr,
    };

    if (values.mode === "range" && values.useRawDirective) {
      if (values.directive.trim() === "") {
        errors.directive = "Enter a BIND $GENERATE directive.";
      }
      if (Object.keys(errors).length > 0) return { errors };
      return {
        errors,
        payload: { ...common, directive: values.directive.trim() },
      };
    }

    const badTtl = ttlError(values.ttl);
    if (badTtl !== undefined) errors.ttl = badTtl;
    const type = canonicalType(values.type);
    if (type === "") errors.type = "Choose a DNS record type.";

    if (values.mode === "cidr") {
      if (canonicalCidr(values.cidr) === undefined) {
        errors.cidr = "Enter a valid IPv4 or IPv6 CIDR prefix (for example 198.51.100.0/22).";
      }
      if (values.template.trim() === "") {
        errors.template = "Enter a hostname template (for example host-{ip-dash}.example.net.).";
      }
      if (values.separator === "") {
        errors.separator = "Enter a separator character (for example -).";
      }
      if (Object.keys(errors).length > 0) return { errors };
      return {
        errors,
        payload: {
          ...common,
          mode: "cidr",
          cidr: values.cidr.trim(),
          type,
          ttl: Number(values.ttl),
          template: values.template.trim(),
          separator: values.separator,
        },
      };
    }

    const startStr = values.start.trim();
    const stopStr = values.stop.trim();
    const stepStr = values.step.trim() === "" ? "1" : values.step.trim();
    const startNum = Number(startStr);
    const stopNum = Number(stopStr);
    const stepNum = Number(stepStr);
    if (!/^\d+$/.test(startStr) || !Number.isSafeInteger(startNum)) {
      errors.start = "Start must be a non-negative whole number up to 9007199254740991.";
    }
    if (!/^\d+$/.test(stopStr) || !Number.isSafeInteger(stopNum)) {
      errors.stop = "Stop must be a non-negative whole number up to 9007199254740991.";
    }
    if (!/^\d+$/.test(stepStr) || !Number.isSafeInteger(stepNum) || stepNum < 1) {
      errors.step = "Step must be a whole number from 1 to 9007199254740991.";
    }
    if (errors.start === undefined && errors.stop === undefined && stopNum < startNum) {
      errors.stop = "Stop must be greater than or equal to Start.";
    }
    if (values.lhs.trim() === "") errors.lhs = "Enter an owner template (LHS), for example $.";
    if (values.rhs.trim() === "") {
      errors.rhs = "Enter an RDATA template (RHS), for example host-$.example.net..";
    }
    if (Object.keys(errors).length > 0) return { errors };
    return {
      errors,
      payload: {
        ...common,
        mode: "range",
        start: startNum,
        stop: stopNum,
        step: stepNum,
        lhs: values.lhs.trim(),
        type,
        ttl: Number(values.ttl),
        rhs: values.rhs.trim(),
      },
    };
  };

  const runLivePreview = () => {
    const { payload, errors } = buildPayload();
    setLocalErrors(errors);
    if (payload === undefined) return;
    previewAbortRef.current?.abort();
    const controller = new AbortController();
    previewAbortRef.current = controller;
    setPreviewPending(true);
    setPreviewError(undefined);
    api
      .createGenerateRule(zone.name, payload, { dryRun: true, view, signal: controller.signal })
      .then(
        (res) => {
          if (controller.signal.aborted || previewAbortRef.current !== controller) return;
          previewAbortRef.current = null;
          setPreviewPending(false);
          setPreviewResult(res);
        },
        (err: unknown) => {
          if (controller.signal.aborted || previewAbortRef.current !== controller) return;
          previewAbortRef.current = null;
          setPreviewPending(false);
          setPreviewResult(undefined);
          setPreviewError(err);
        },
      );
  };

  const save = useAction(async (wasUnsure: boolean) => {
    cancelLivePreview();
    const { payload, errors } = buildPayload();
    setLocalErrors(errors);
    if (payload === undefined) return;
    if (!editing && wasUnsure) {
      try {
        const listed = await api.listGenerateRules(zone.name, view);
        const already = listed.items.find(
          (r) => !initialIds.has(r.id) && matchesGenerateRule(r, values),
        );
        if (already !== undefined) {
          onAlreadyCreated?.();
          return;
        }
      } catch {
        // Proceed with the create attempt if reading the list failed.
      }
    }
    edits.start();
    let saved: GenerateRule;
    try {
      saved = await unsureOf(
        editing
          ? api.updateGenerateRule(zone.name, base.id, payload, base.version ?? "", view)
          : api
              .createGenerateRule(zone.name, payload, { dryRun: false, view })
              .then((res) => res.rule),
        onReload,
      );
    } catch (error) {
      edits.fail(mayBeDone(error));
      throw error;
    }
    onSaved(saved);
  });

  const close = () => {
    guard(() => {
      previewAbortRef.current?.abort();
      if (save.error !== undefined) onReload();
      onClose();
    });
  };

  const apiError = (field: string) => fieldError(save.error, field);
  const errorOf = (field: string) => localErrors[field] ?? apiError(field);
  const known = [
    "directive",
    "mode",
    "start",
    "stop",
    "step",
    "lhs",
    "rhs",
    "ttl",
    "type",
    "cidr",
    "template",
    "separator",
    "linked_pair",
    "linked_zone",
    "linked_view",
    "priority",
    "comment",
  ].some((f) => apiError(f) !== undefined);

  const conflict = editing ? currentGenerateRule(save.error) : undefined;
  const deletedConflict =
    editing &&
    save.error instanceof ApiError &&
    isProblem(save.error.problem, "version_conflict") &&
    save.error.problem.current === null;

  if (
    pendingResync &&
    conflict === undefined &&
    rule !== undefined &&
    base !== undefined &&
    rule.version !== base.version
  ) {
    setPendingResync(false);
    setBase(rule);
  }

  return (
    <Dialog
      title={editing ? `Edit $GENERATE rule ${base.id}` : "New $GENERATE rule"}
      onClose={close}
      wide
    >
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          if (!canEdit || deletedConflict) return;
          const { errors } = buildPayload();
          setLocalErrors(errors);
          if (Object.keys(errors).length > 0) return;
          save.run(save.unsure);
        }}
      >
        {!canEdit && <OnlyReads what="this" />}
        {view !== undefined && (
          <p className="muted">
            In view <code>{view}</code>
          </p>
        )}

        <Radios
          legend="Rule syntax"
          value={values.mode}
          options={[
            {
              value: "range",
              label: "BIND syntax",
              hint: "Numeric range (start-stop/step) with $ or ${offset,width,base} templates, or a raw $GENERATE directive.",
            },
            {
              value: "cidr",
              label: "CIDR block",
              hint: "IPv4 or IPv6 CIDR prefix with a hostname template for large or multi-octet networks.",
            },
          ]}
          onChange={(v) => {
            const nextMode = v as GenerateMode;
            updateField("mode", nextMode);
            if (nextMode === "cidr" && !cidrTypes.includes(values.type as "PTR" | "A" | "AAAA")) {
              updateField("type", reverse ? "PTR" : "A");
            }
            if (nextMode === "range" && values.directive.trim().startsWith(";")) {
              updateField("directive", "");
            }
          }}
        />

        {values.mode === "range" && (
          <>
            <Checkbox
              label="Use raw BIND $GENERATE directive"
              checked={values.useRawDirective}
              onChange={(checked) => {
                updateField("useRawDirective", checked);
                if (checked && values.directive.trim().startsWith(";")) {
                  updateField("directive", "");
                }
              }}
            />
            {values.useRawDirective ? (
              <TextAreaField
                autoFocus
                label="BIND $GENERATE directive"
                rows={2}
                placeholder={
                  reverse
                    ? "$GENERATE 1-254 $ 3600 IN PTR host-$.example.net."
                    : "$GENERATE 1-254 host-$ 3600 IN A 192.0.2.$"
                }
                hint="Supports start-stop[/step], $, ${offset,width,base} (d, o, x, X, n, N), and $$."
                value={values.directive}
                error={errorOf("directive")}
                onChange={(v) => {
                  updateField("directive", v);
                }}
              />
            ) : (
              <div className="form-grid">
                <TextField
                  code
                  autoFocus
                  label="Start"
                  inputMode="numeric"
                  value={values.start}
                  error={errorOf("start")}
                  hint={
                    editing && isDisputed("start")
                      ? `Current value on the server: ${String(base.start ?? "")}`
                      : undefined
                  }
                  onChange={(v) => {
                    updateField("start", v);
                  }}
                />
                <TextField
                  code
                  label="Stop"
                  inputMode="numeric"
                  value={values.stop}
                  error={errorOf("stop")}
                  hint={
                    editing && isDisputed("stop")
                      ? `Current value on the server: ${String(base.stop ?? "")}`
                      : undefined
                  }
                  onChange={(v) => {
                    updateField("stop", v);
                  }}
                />
                <TextField
                  code
                  label="Step"
                  inputMode="numeric"
                  value={values.step}
                  error={errorOf("step")}
                  onChange={(v) => {
                    updateField("step", v);
                  }}
                />
                <TextField
                  code
                  label="Owner template (LHS)"
                  placeholder={reverse ? "$" : "host-$"}
                  value={values.lhs}
                  error={errorOf("lhs")}
                  hint={
                    editing && isDisputed("lhs") && base.lhs !== undefined ? (
                      <>
                        Current value on the server: <Data value={base.lhs} />
                      </>
                    ) : (
                      "Relative owner with $ or ${offset,width,base}."
                    )
                  }
                  onChange={(v) => {
                    updateField("lhs", v);
                  }}
                />
                <SelectField
                  label="Record type"
                  value={values.type}
                  options={rangeTypeOptions.map((t) => ({ value: t, label: t }))}
                  error={errorOf("type")}
                  onChange={(v) => {
                    updateField("type", v);
                  }}
                />
                <TextField
                  code
                  label="TTL"
                  inputMode="numeric"
                  value={values.ttl}
                  error={errorOf("ttl")}
                  onChange={(v) => {
                    updateField("ttl", v);
                  }}
                />
                <TextField
                  code
                  label="RDATA template (RHS)"
                  placeholder={reverse ? "host-$.example.net." : "192.0.2.$"}
                  value={values.rhs}
                  error={errorOf("rhs")}
                  hint={
                    editing && isDisputed("rhs") && base.rhs !== undefined ? (
                      <>
                        Current value on the server: <Data value={base.rhs} />
                      </>
                    ) : undefined
                  }
                  onChange={(v) => {
                    updateField("rhs", v);
                  }}
                />
              </div>
            )}
          </>
        )}

        {values.mode === "cidr" && (
          <div className="form-grid">
            <TextField
              code
              autoFocus
              label="CIDR prefix"
              placeholder="198.51.100.0/22 or 2001:db8:1::/64"
              value={values.cidr}
              error={errorOf("cidr")}
              onChange={(v) => {
                updateField("cidr", v);
              }}
            />
            <SelectField
              label="Record type"
              value={values.type}
              options={cidrTypeOptions.map((t) => ({ value: t, label: t }))}
              error={errorOf("type")}
              onChange={(v) => {
                updateField("type", v);
              }}
            />
            <TextField
              code
              label="TTL"
              inputMode="numeric"
              value={values.ttl}
              error={errorOf("ttl")}
              onChange={(v) => {
                updateField("ttl", v);
              }}
            />
            <TextField
              code
              label="Hostname template"
              placeholder="host-{ip-dash}.example.net."
              hint="Placeholders: {ip-dash}, {ip-hex}, {oct1}..{oct4}."
              value={values.template}
              error={errorOf("template")}
              onChange={(v) => {
                updateField("template", v);
              }}
            />
            <TextField
              code
              label="Separator"
              placeholder="-"
              value={values.separator}
              error={errorOf("separator")}
              onChange={(v) => {
                updateField("separator", v);
              }}
            />
          </div>
        )}

        <fieldset className="record stack">
          <legend>Forward ↔ reverse auto-link</legend>
          <Checkbox
            label="Auto-link forward/reverse zone"
            hint="Synthesize complementary A/AAAA or PTR records in the paired primary zone without duplicating rules (requires Editor + manage_generate on both zones)."
            checked={values.linkedPair}
            error={errorOf("linked_pair")}
            onChange={(checked) => {
              updateField("linkedPair", checked);
            }}
          />
          {values.linkedPair && (
            <div className="form-grid">
              <SelectField
                label="Linked zone"
                value={values.linkedZone}
                disabled={zonesResource.loading}
                options={[
                  { value: "", label: "Auto-detect matching primary zone" },
                  ...linkedZoneOptions,
                ]}
                hint={
                  zonesResource.loading
                    ? "Loading primary zones…"
                    : "Optional. Leave on Auto-detect to match the complementary hosted primary zone."
                }
                error={
                  errorOf("linked_zone") ??
                  (zonesResource.error !== undefined
                    ? errorMessage(zonesResource.error)
                    : undefined)
                }
                onChange={(v) => {
                  updateField("linkedZone", v);
                }}
              />
              <TextField
                code
                label="Linked view (optional)"
                placeholder="Default view"
                value={values.linkedView}
                error={errorOf("linked_view")}
                onChange={(v) => {
                  updateField("linkedView", v);
                }}
              />
            </div>
          )}
          {values.linkedPair && (
            <Checkbox
              label="Suppress paired synthesis on explicit override"
              hint="Recommended (default). When an explicit PTR or A/AAAA override is created on one side, suppress the orphaned synthetic record on the paired side."
              checked={values.suppressPairedOverride}
              onChange={(checked) => {
                updateField("suppressPairedOverride", checked);
              }}
            />
          )}
        </fieldset>

        <fieldset className="record stack">
          <legend>Precedence, transfer and metadata</legend>
          <div className="form-grid">
            <SelectField
              label="Override precedence mode"
              value={values.overrideMode}
              options={[
                { value: "rrtype", label: "Per record type (default)" },
                { value: "owner", label: "Whole owner name" },
              ]}
              hint="In per-type mode, an explicit TXT can coexist with synthetic A/PTR; CNAME always overrides all types."
              onChange={(v) => {
                updateField("overrideMode", v as GenerateOverrideMode);
              }}
            />
            <TextField
              code
              label="Priority"
              inputMode="numeric"
              hint={
                editing && isDisputed("priority") ? (
                  <>
                    Current value on the server: <code>{base.priority}</code>
                  </>
                ) : (
                  "Lower numbers are evaluated first (-1000000 to 1000000)."
                )
              }
              value={values.priority}
              error={errorOf("priority")}
              onChange={(v) => {
                updateField("priority", v);
              }}
            />
            <TextField
              label="Comment"
              placeholder="Optional note for operators"
              hint={
                editing && isDisputed("comment") ? (
                  <>
                    Current value on the server:{" "}
                    {base.comment !== undefined && base.comment !== null ? (
                      <Data value={base.comment} />
                    ) : (
                      "None"
                    )}
                  </>
                ) : undefined
              }
              value={values.comment}
              error={errorOf("comment")}
              onChange={(v) => {
                updateField("comment", v);
              }}
            />
          </div>
          <Checkbox
            label="Expand in AXFR/IXFR transfers"
            hint="Only applies to ranges within the server AXFR expansion limit (default 4,096 records); explicit overrides are never duplicated."
            checked={values.expandInXfr}
            onChange={(checked) => {
              updateField("expandInXfr", checked);
            }}
          />
          <Checkbox
            label="Disable rule"
            checked={values.disabled}
            onChange={(checked) => {
              updateField("disabled", checked);
            }}
          />
        </fieldset>

        <section className="card stack" aria-labelledby="live-preview-heading">
          <div className="page-head">
            <div>
              <h3 id="live-preview-heading">Live preview (first 5 &amp; last 5)</h3>
              <p className="field-hint">
                Validates the rule on the server without writing any records to the zone.
              </p>
            </div>
            <Button isPending={previewPending} onPress={runLivePreview}>
              Preview samples
            </Button>
          </div>
          {previewError !== undefined && (
            <Notice tone="danger" alert title="Preview failed">
              <p>
                <Data sentence value={errorMessage(previewError)} />
              </p>
            </Notice>
          )}
          {previewResult !== undefined && (
            <div className="stack">
              <p>
                <strong>Range size:</strong>{" "}
                {formatRangeSize(previewResult.rule.range_count, previewResult.rule.range_exact)}
                {previewResult.rule.directive !== undefined &&
                  raw(previewResult.rule.directive) !== raw("") && (
                    <>
                      {" "}
                      ·{" "}
                      <code>
                        <Data value={previewResult.rule.directive} />
                      </code>
                    </>
                  )}
              </p>
              <GenerateWarningsNotice warnings={previewResult.warnings} />
              <SampleTable
                title={`Primary zone (${plain(zone.name)})`}
                samples={previewResult.samples}
              />
              {previewResult.paired_samples.length > 0 && (
                <SampleTable
                  title={
                    previewResult.rule.linked_zone !== undefined &&
                    previewResult.rule.linked_zone !== null
                      ? `Paired zone (${plain(previewResult.rule.linked_zone)})`
                      : "Paired zone"
                  }
                  samples={previewResult.paired_samples}
                />
              )}
              <p className="field-hint">Preview only — no records were written to the zone.</p>
            </div>
          )}
        </section>

        <ChangeError
          title={editing ? "Could not save the rule" : "Could not create the rule"}
          change={save}
          known={known}
          advice={
            editing
              ? "Read what is there now before saving again, so you do not overwrite another change."
              : "Close this to see whether the rule is on the list, or check the fields and try again."
          }
          {...(editing && !deletedConflict
            ? {
                onRead: () => {
                  if (conflict !== undefined) {
                    setBase(conflict);
                    setPendingResync(false);
                  } else if (rule !== undefined && rule.version !== base.version) {
                    setBase(rule);
                    setPendingResync(false);
                  } else {
                    setPendingResync(true);
                  }
                  save.settle();
                  onReload();
                },
              }
            : {})}
        >
          {conflict !== undefined && (
            <dl className="facts">
              {conflict.directive !== undefined && raw(conflict.directive) !== raw("") && (
                <div>
                  <dt>Current directive</dt>
                  <dd className="code">
                    <Data value={conflict.directive} />
                  </dd>
                </div>
              )}
              <div>
                <dt>Current priority</dt>
                <dd className="code">{conflict.priority}</dd>
              </div>
              <div>
                <dt>Current status</dt>
                <dd>{statusLabel[conflict.status]}</dd>
              </div>
              {conflict.linked_zone !== undefined && conflict.linked_zone !== null && (
                <div>
                  <dt>Current linked zone</dt>
                  <dd className="code">
                    <Data value={conflict.linked_zone} />
                  </dd>
                </div>
              )}
              <div>
                <dt>Current comment</dt>
                <dd>
                  {conflict.comment !== undefined && conflict.comment !== null ? (
                    <Data value={conflict.comment} />
                  ) : (
                    "None"
                  )}
                </dd>
              </div>
            </dl>
          )}
          {deletedConflict && <p>This rule was deleted on the server.</p>}
        </ChangeError>

        <div className="dialog-actions">
          <Button onPress={close}>{canEdit ? "Cancel" : "Close"}</Button>
          {canEdit && (
            <Button
              type="submit"
              look="primary"
              isDisabled={deletedConflict}
              isPending={save.pending}
            >
              {editing ? "Save rule" : "Create rule"}
            </Button>
          )}
        </div>
      </form>
    </Dialog>
  );
}

function SampleTable({
  title,
  samples,
}: {
  title: string;
  samples: readonly GenerateSampleRecord[];
}) {
  if (samples.length === 0) return null;
  return (
    <div className="stack-tight">
      <h4>{title}</h4>
      <Table label={title} columns={["Edge", "Name", "TTL", "Type", "Records"]}>
        {samples.map((s, i) => (
          <Row key={`${s.position}-${keyOf(s.name)}-${String(i)}`}>
            <Cell label="Edge" className="cell-short">
              <Badge tone="neutral">{s.position === "first" ? "First" : "Last"}</Badge>
            </Cell>
            <HeaderCell className="code">
              <Data value={s.name} />
            </HeaderCell>
            <Cell label="TTL" className="code cell-short">
              {s.ttl}
            </Cell>
            <Cell label="Type" className="code cell-short">
              {s.type}
            </Cell>
            <Cell label="Records" className="code">
              {s.records.map((rec, j) => (
                <span key={`${keyOf(rec)}-${String(j)}`}>
                  {j > 0 && ", "}
                  <Data value={rec} />
                </span>
              ))}
            </Cell>
          </Row>
        ))}
      </Table>
    </div>
  );
}
