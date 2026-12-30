import { useState, type ReactNode } from "react";
import { Link, useNavigate } from "react-router";
import { api, currentZone, fieldError, mayBeDone } from "../../api/client";
import type { ImportGenerateMode, ImportZoneFormat, ImportZoneResult, Zone } from "../../api/types";
import { useAction } from "../../hooks/useAction";
import { useEdits } from "../../hooks/useEdits";
import { usePages } from "../../hooks/usePages";
import { useResource } from "../../hooks/useResource";
import { effectiveViewRole } from "../../layout/access";
import { useAccount } from "../../session/context";
import { ChangeError } from "../../ui/Async";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { ConfirmDialog } from "../../ui/ConfirmDialog";
import { Data } from "../../ui/Data";
import { Dialog } from "../../ui/Dialog";
import { Checkbox, SelectField, TextAreaField, TextField } from "../../ui/fields";
import { Notice } from "../../ui/Notice";
import { useNotify } from "../../ui/notifications";
import { Time } from "../../ui/Timestamp";
import { useUnsaved, useUnsavedRegistry } from "../../ui/unsaved";
import { exact, keyOf, plain, raw, type AnyText, type Untrusted } from "../../untrusted";
import { GroupWarningsNotice } from "../groups/GroupWarningsNotice";
import { fetchRecordGroupOptions, groupPath } from "../groups/path";
import { useZone } from "./context";
import { zonePath } from "./path";

function confineLabel(value: boolean | null | undefined): string {
  if (value === true) return "On";
  if (value === false) return "Off";
  return "Inherit server default";
}

function parseAutoPtrTtl(text: string): { value?: number; error?: string } {
  const trimmed = text.trim();
  if (trimmed === "") return { value: 3600 };
  if (!/^\d{1,10}$/.test(trimmed)) {
    return { error: "Auto-PTR TTL must be a whole number from 1 to 2147483647." };
  }
  const n = Number(trimmed);
  if (!Number.isInteger(n) || n < 1 || n > 2147483647) {
    return { error: "Auto-PTR TTL must be a whole number from 1 to 2147483647." };
  }
  return { value: n };
}

function formatAutoPtr(
  cfg:
    | {
        enabled?: boolean;
        prefix?: AnyText;
        suffix?: AnyText;
        separator?: AnyText;
        ttl?: number;
      }
    | null
    | undefined,
): ReactNode {
  if (!cfg?.enabled) return "Off";
  const hasPrefix = cfg.prefix !== undefined && raw(cfg.prefix) !== raw("");
  const hasSuffix = cfg.suffix !== undefined && raw(cfg.suffix) !== raw("");
  const hasSeparator = cfg.separator !== undefined && raw(cfg.separator) !== raw("");
  return (
    <>
      On ({hasSuffix && cfg.suffix !== undefined ? <Data value={cfg.suffix} /> : "no suffix"}
      {hasPrefix && cfg.prefix !== undefined && (
        <>
          , prefix <Data value={cfg.prefix} />
        </>
      )}
      {hasSeparator && cfg.separator !== undefined && (
        <>
          , separator <Data value={cfg.separator} />
        </>
      )}
      , TTL {String(cfg.ttl ?? 3600)})
    </>
  );
}

function formatReportChannel(value: AnyText | null | undefined): ReactNode {
  if (value === null || value === undefined) return "Inherit server default";
  if (raw(value) === raw("")) return "Disabled";
  return <Data value={value} />;
}

interface AutoPtrDraft {
  enabled: boolean;
  suffix: string;
  prefix: string;
  separator: string;
  ttl: string;
}

interface RoutingValues {
  aliasOf: string;
  templateZone: string;
  autoPtr: string;
}

interface ProtocolValues {
  confineChoice: string;
  reportChoice: string;
}

interface RecordGroupsValues {
  groupsJson: string;
}

function recordGroupsOf(zone: Zone): RecordGroupsValues {
  return { groupsJson: JSON.stringify(zone.record_groups ?? []) };
}

function autoPtrOf(zone: Zone): AutoPtrDraft {
  return {
    enabled: Boolean(zone.auto_ptr?.enabled),
    suffix: zone.auto_ptr?.suffix === undefined ? "" : exact(zone.auto_ptr.suffix),
    prefix: zone.auto_ptr?.prefix === undefined ? "" : exact(zone.auto_ptr.prefix),
    separator: zone.auto_ptr?.separator === undefined ? "-" : exact(zone.auto_ptr.separator),
    ttl: String(zone.auto_ptr?.ttl ?? 3600),
  };
}

function routingOf(zone: Zone): RoutingValues {
  return {
    aliasOf: zone.alias_of === null || zone.alias_of === undefined ? "" : exact(zone.alias_of),
    templateZone: zone.template === null || zone.template === undefined ? "" : exact(zone.template),
    autoPtr: JSON.stringify(autoPtrOf(zone)),
  };
}

function protocolOf(zone: Zone): ProtocolValues {
  const confineChoice =
    zone.confine_to_zone === true ? "on" : zone.confine_to_zone === false ? "off" : "inherit";
  const reportChoice =
    zone.report_channel === null || zone.report_channel === undefined
      ? "inherit"
      : exact(zone.report_channel) === ""
        ? "off"
        : `custom:${exact(zone.report_channel)}`;
  return { confineChoice, reportChoice };
}

/** What only administrators change in a zone: query logging, options, routing, import/export, and deletion. */
export function SettingsPage() {
  const {
    zone,
    reload,
    replace,
    drop,
    hasDefaultView,
    firstAllowedView,
    canManageOptions,
    canManageGroupsBinding,
    canManageTransfers,
    canManageZone,
  } = useZone();
  const account = useAccount();
  const { forget } = useUnsavedRegistry();
  const navigate = useNavigate();
  const notify = useNotify();
  const [hours, setHours] = useState("24");
  const [deleting, setDeleting] = useState(false);
  const [autoPtrTtlError, setAutoPtrTtlError] = useState<string>();
  const [reportDomainError, setReportDomainError] = useState<string>();
  const [importFormat, setImportFormat] = useState<ImportZoneFormat>("auto");
  const [importGenerateMode, setImportGenerateMode] = useState<ImportGenerateMode>("dynamic");
  const [importContent, setImportContent] = useState("");
  const [importOverwrite, setImportOverwrite] = useState(false);
  const [importResult, setImportResult] = useState<ImportZoneResult | null>(null);
  const [exportedText, setExportedText] = useState<string | null>(null);
  const [importExportView, setImportExportView] = useState(() =>
    hasDefaultView ? "" : firstAllowedView,
  );
  const [cloneTarget, setCloneTarget] = useState("");
  const [groupToAdd, setGroupToAdd] = useState("");
  const [detachingGroup, setDetachingGroup] = useState<string>();
  const [tenantId, setTenantId] = useState(() => zone.tenant_id ?? "");
  const [syncedTenantVersion, setSyncedTenantVersion] = useState(zone.version);
  if (syncedTenantVersion !== zone.version) {
    setSyncedTenantVersion(zone.version);
    setTenantId(zone.tenant_id ?? "");
  }

  const allTenantsPages = usePages(
    account.administrator ? "tenants-zone-settings" : "tenants-zone-settings/none",
    (cursor, signal) =>
      account.administrator
        ? api.listTenants(cursor, signal)
        : Promise.resolve({ items: [], next_cursor: null }),
  );
  const viewsResource = useResource(`views/${keyOf(zone.name)}`, (signal) =>
    api.listViews(zone.name, signal),
  );
  const namedViews = viewsResource.data?.items ?? [];
  const effectiveTransferView =
    !hasDefaultView && importExportView === "" ? firstAllowedView : importExportView;
  const activeTransferViewInfo =
    effectiveTransferView !== ""
      ? namedViews.find((v) => v.name === effectiveTransferView)
      : undefined;
  const transferViewRole = effectiveViewRole(
    zone,
    effectiveTransferView,
    activeTransferViewInfo?.role,
  );
  const canExportTargetView = hasDefaultView || effectiveTransferView !== "";
  const canImportTargetView =
    zone.kind === "primary" && (transferViewRole === "editor" || transferViewRole === "zone_admin");

  const routingEdits = useEdits(routingOf(zone), zone);
  const protocolEdits = useEdits(protocolOf(zone), zone);
  const groupEdits = useEdits(recordGroupsOf(zone), zone);
  const {
    values: routingValues,
    set: setRouting,
    changes: routingChanges,
    isDisputed: isRoutingDisputed,
  } = routingEdits;
  const {
    values: protocolValues,
    set: setProtocol,
    changes: protocolChanges,
    isDisputed: isProtocolDisputed,
  } = protocolEdits;
  const {
    values: groupValues,
    set: setGroupValues,
    changes: groupChanges,
    isDisputed: isGroupsDisputed,
  } = groupEdits;

  const autoPtrDraft = JSON.parse(routingValues.autoPtr) as AutoPtrDraft;
  const setAutoPtr = (patch: Partial<AutoPtrDraft>) => {
    setRouting("autoPtr", JSON.stringify({ ...autoPtrDraft, ...patch }));
  };
  const currentRecordGroups = JSON.parse(groupValues.groupsJson) as string[];
  const setCurrentRecordGroups = (next: string[]) => {
    setGroupValues("groupsJson", JSON.stringify(next));
  };
  const savedRecordGroups = new Set(zone.record_groups ?? []);
  const groupsResource = useResource(
    canManageGroupsBinding ? "record-groups-options" : "record-groups-options/none",
    (signal) =>
      canManageGroupsBinding
        ? fetchRecordGroupOptions(signal)
        : Promise.resolve({ items: [], truncated: false }),
  );
  const availableGroupsToAdd = (groupsResource.data?.items ?? [])
    .map((g) => g.name)
    .filter((name) => !currentRecordGroups.includes(name));
  const selectedGroupToAdd = availableGroupsToAdd.includes(groupToAdd)
    ? groupToAdd
    : (availableGroupsToAdd[0] ?? "");

  const confineChoice = protocolValues.confineChoice;
  const reportMode =
    protocolValues.reportChoice === "inherit"
      ? "inherit"
      : protocolValues.reportChoice === "off"
        ? "off"
        : "custom";
  const reportDomain = protocolValues.reportChoice.startsWith("custom:")
    ? protocolValues.reportChoice.slice(7)
    : "";

  const groupsDirty = Object.keys(groupChanges).length > 0;
  const unsaved =
    Object.keys(routingChanges).length > 0 ||
    Object.keys(protocolChanges).length > 0 ||
    groupsDirty;
  useUnsaved(unsaved ? `Settings for ${plain(zone.name)}` : undefined);

  const [submittedDisabled, setSubmittedDisabled] = useState<boolean>();
  const [submittedQueryLog, setSubmittedQueryLog] = useState<{
    enabled: boolean;
    hours: number | null;
  }>();
  const [submittedEcs, setSubmittedEcs] = useState<boolean>();
  const [submittedRouting, setSubmittedRouting] = useState<{
    aliasOf: string | null;
    template: string | null;
    autoPtr:
      | { enabled: boolean; prefix?: string; suffix?: string; separator?: string; ttl?: number }
      | null
      | undefined;
  }>();
  const [submittedProtocol, setSubmittedProtocol] = useState<{
    confine: boolean | null;
    report: string | null;
  }>();

  const readCurrent = (error: unknown, settle: () => void) => {
    const conflict = currentZone(error);
    settle();
    if (conflict !== undefined) {
      replace(conflict);
    } else {
      reload();
    }
  };

  const { enabled } = zone.query_log;
  const ecsEnabled = zone.ecs_enabled;
  const zoneDisabled = Boolean(zone.disabled);
  const zonePlain = exact(zone.name).toLowerCase();
  const isReverseZone =
    zonePlain === "in-addr.arpa" ||
    zonePlain.endsWith(".in-addr.arpa") ||
    zonePlain === "ip6.arpa" ||
    zonePlain.endsWith(".ip6.arpa");
  const isPrimary = zone.kind === "primary";
  const isSecondary = zone.kind === "secondary" || zone.kind === "secondary_catalog";

  const toggleDisabled = useAction(async () => {
    const nextDisabled = !zoneDisabled;
    setSubmittedDisabled(nextDisabled);
    try {
      replace(await api.setZoneOptions(zone, { disabled: nextDisabled }));
    } catch (error) {
      if (mayBeDone(error)) drop();
      throw error;
    }
    notify(zoneDisabled ? "Zone enabled for DNS answers." : "Zone disabled from DNS answers.");
  });
  const toggle = useAction(async () => {
    const end = hours === "" ? null : Number(hours);
    const nextEnabled = !enabled;
    const nextHours = enabled ? null : end;
    setSubmittedQueryLog({ enabled: nextEnabled, hours: nextHours });
    try {
      replace(await api.setZoneQueryLog(zone, { enabled: nextEnabled, hours: nextHours }));
    } catch (error) {
      if (mayBeDone(error)) drop();
      throw error;
    }
    notify(enabled ? "Query logging is off." : "Query logging is on.");
  });
  const [notifyError, setNotifyError] = useState<Untrusted>();
  const sendNotify = useAction(async () => {
    setNotifyError(undefined);
    const res = await api.notifyZone(zone.name);
    if (res.error !== undefined && exact(res.error) !== "") {
      setNotifyError(res.error);
      return;
    }
    notify(
      res.notify_failed > 0
        ? `NOTIFY sent to ${String(res.sent)} target(s) (${String(res.notify_failed)} failed).`
        : `NOTIFY sent to ${String(res.sent)} target(s).`,
    );
  });
  const triggerResync = useAction(async () => {
    await api.resyncZone(zone.name);
    notify("Zone resynchronization scheduled.");
  });
  const toggleEcs = useAction(async () => {
    const nextEcs = !ecsEnabled;
    setSubmittedEcs(nextEcs);
    try {
      replace(await api.setZoneEcs(zone, { enabled: nextEcs }));
    } catch (error) {
      if (mayBeDone(error)) drop();
      throw error;
    }
    notify(
      ecsEnabled
        ? "EDNS Client Subnet is off for this zone."
        : "EDNS Client Subnet is on for this zone.",
    );
  });
  const saveProtocolOptions = useAction(async () => {
    const confine = confineChoice === "on" ? true : confineChoice === "off" ? false : null;
    const report =
      reportMode === "inherit" ? null : reportMode === "off" ? "" : reportDomain.trim();
    const sent: Partial<ProtocolValues> = {
      confineChoice: protocolValues.confineChoice,
      reportChoice: protocolValues.reportChoice,
    };
    setSubmittedProtocol({ confine, report });
    protocolEdits.start();
    let next: Zone;
    try {
      next = await api.setZoneOptions(zone, {
        confine_to_zone: confine,
        report_channel: report,
      });
    } catch (error) {
      if (mayBeDone(error)) drop();
      protocolEdits.fail(mayBeDone(error));
      throw error;
    }
    replace(next);
    protocolEdits.settle(sent, protocolOf(next));
    notify("DNS protocol options saved.");
  });
  const saveRoutingOptions = useAction(async () => {
    const nextAlias = routingValues.aliasOf.trim() === "" ? null : routingValues.aliasOf.trim();
    const nextTemplate =
      routingValues.templateZone.trim() === "" ? null : routingValues.templateZone.trim();
    const parsedTtl = parseAutoPtrTtl(autoPtrDraft.ttl);
    const nextAutoPtr = isReverseZone
      ? autoPtrDraft.enabled
        ? {
            enabled: true,
            suffix: autoPtrDraft.suffix.trim(),
            prefix: autoPtrDraft.prefix.trim(),
            separator: autoPtrDraft.separator,
            ttl: parsedTtl.value ?? 3600,
          }
        : null
      : undefined;
    const sent: Partial<RoutingValues> = {
      aliasOf: routingValues.aliasOf,
      templateZone: routingValues.templateZone,
      ...(isReverseZone ? { autoPtr: routingValues.autoPtr } : {}),
    };
    setSubmittedRouting({
      aliasOf: nextAlias,
      template: nextTemplate,
      autoPtr: isReverseZone ? nextAutoPtr : undefined,
    });
    routingEdits.start();
    let next: Zone;
    try {
      next = await api.setZoneOptions(zone, {
        alias_of: nextAlias,
        template: nextTemplate,
        ...(nextAutoPtr !== undefined ? { auto_ptr: nextAutoPtr } : {}),
      });
    } catch (error) {
      if (mayBeDone(error)) drop();
      routingEdits.fail(mayBeDone(error));
      throw error;
    }
    replace(next);
    routingEdits.settle(sent, routingOf(next));
    notify("Zone routing options saved.");
  });
  const saveRecordGroups = useAction(async () => {
    const sent: Partial<RecordGroupsValues> = { groupsJson: groupValues.groupsJson };
    groupEdits.start();
    let next: Zone;
    try {
      next = await api.setZoneOptions(zone, { record_groups: currentRecordGroups });
    } catch (error) {
      if (mayBeDone(error)) drop();
      groupEdits.fail(mayBeDone(error));
      throw error;
    }
    replace(next);
    groupEdits.settle(sent, recordGroupsOf(next));
    notify("Zone record groups saved.");
  });
  const saveTenant = useAction(async () => {
    const nextTenant = tenantId.trim() === "" ? null : tenantId.trim();
    try {
      replace(await api.setZoneOptions(zone, { tenant_id: nextTenant }));
    } catch (error) {
      if (mayBeDone(error)) drop();
      throw error;
    }
    notify(
      nextTenant === null
        ? "Zone removed from tenant (now global)."
        : `Zone assigned to tenant ${nextTenant}.`,
    );
  });
  const runImport = useAction(async (dryRun: boolean) => {
    const useGenerateMode = importFormat === "auto" || importFormat === "bind";
    const res = await api.importZone(
      zone.name,
      {
        format: importFormat,
        content: importContent,
        overwrite: importOverwrite,
        ...(useGenerateMode ? { generate_mode: importGenerateMode } : {}),
      },
      dryRun,
      effectiveTransferView === "" ? undefined : effectiveTransferView,
    );
    setImportResult(res);
    const genSuffix =
      res.generate_rules !== undefined && res.generate_rules > 0
        ? ` and ${String(res.generate_rules)} $GENERATE rule(s)`
        : "";
    if (dryRun) {
      notify(`Validated ${String(res.imported)} record set(s)${genSuffix} (${res.format}).`);
    } else {
      notify(`Imported ${String(res.imported)} record set(s)${genSuffix} (${res.format}).`);
      reload();
    }
  });
  const runExport = useAction(async () => {
    const text = await api.exportZone(
      zone.name,
      undefined,
      effectiveTransferView === "" ? undefined : effectiveTransferView,
    );
    setExportedText(text);
    notify("Zone exported in BIND format.");
  });
  const runClone = useAction(async () => {
    const created = await api.cloneZone(zone.name, cloneTarget.trim());
    notify(
      <>
        Zone cloned to <Data value={created.name} />.
      </>,
    );
    await navigate(zonePath(created.name));
  });

  const disabledConflict = currentZone(toggleDisabled.error);
  const queryLogConflict = currentZone(toggle.error);
  const ecsConflict = currentZone(toggleEcs.error);
  const routingConflict = currentZone(saveRoutingOptions.error);
  const protocolConflict = currentZone(saveProtocolOptions.error);
  const groupsConflict = currentZone(saveRecordGroups.error);
  const isAlias = zone.alias_of !== null && zone.alias_of !== undefined;
  const protocolKnown =
    fieldError(saveProtocolOptions.error, "report_channel") !== undefined ||
    fieldError(saveProtocolOptions.error, "confine_to_zone") !== undefined;

  return (
    <div className="stack-wide form-narrow">
      <section aria-labelledby="zone-status">
        <h2 id="zone-status">
          Zone status {zoneDisabled && <Badge tone="warning">Disabled</Badge>}
        </h2>
        <p>
          {zoneDisabled
            ? "Disabled. Every server stops answering DNS queries and pauses zone transfers, NOTIFY, Update Forwarding, and secondary/catalog sync while keeping its records and history."
            : "Active. Every server answers authoritative DNS queries for this zone."}
        </p>
        <ChangeError
          title="Could not change zone status"
          change={toggleDisabled}
          advice="Read the zone before you try again."
          onRead={() => {
            readCurrent(toggleDisabled.error, toggleDisabled.settle);
          }}
        >
          {disabledConflict !== undefined && (
            <dl className="facts">
              <div>
                <dt>Current status</dt>
                <dd>{disabledConflict.disabled ? "Disabled" : "Active"}</dd>
              </div>
              {submittedDisabled !== undefined && (
                <div>
                  <dt>Submitted status</dt>
                  <dd>{submittedDisabled ? "Disabled" : "Active"}</dd>
                </div>
              )}
            </dl>
          )}
        </ChangeError>
        <p>
          <Button isPending={toggleDisabled.pending} onPress={toggleDisabled.run}>
            {zoneDisabled ? "Enable zone" : "Disable zone"}
          </Button>
        </p>
      </section>
      <section aria-labelledby="query-log">
        <h2 id="query-log">Query logging</h2>
        <p>
          {enabled ? (
            <>
              On for this zone, in every server
              {zone.query_log.until === null ? (
                ", with no end set."
              ) : (
                <>
                  , until <Time value={zone.query_log.until} />.
                </>
              )}
            </>
          ) : (
            "Off. When on, every server writes each query to this zone in its query log, with the address of who asks."
          )}
        </p>
        {!enabled && (
          <SelectField
            label="For how long"
            value={hours}
            options={[
              { value: "1", label: "1 hour" },
              { value: "4", label: "4 hours" },
              { value: "24", label: "24 hours" },
              { value: "72", label: "72 hours" },
              { value: "", label: "Until I turn it off" },
            ]}
            onChange={setHours}
          />
        )}
        <ChangeError
          title="Could not change query logging"
          change={toggle}
          advice="Read the zone before you try again."
          onRead={() => {
            readCurrent(toggle.error, toggle.settle);
          }}
        >
          {queryLogConflict !== undefined && (
            <dl className="facts">
              <div>
                <dt>Current query logging</dt>
                <dd>
                  {queryLogConflict.query_log.enabled ? (
                    queryLogConflict.query_log.until === null ? (
                      "On (no end)"
                    ) : (
                      <>
                        On until <Time value={queryLogConflict.query_log.until} />
                      </>
                    )
                  ) : (
                    "Off"
                  )}
                </dd>
              </div>
              {submittedQueryLog !== undefined && (
                <div>
                  <dt>Submitted query logging</dt>
                  <dd>
                    {submittedQueryLog.enabled
                      ? submittedQueryLog.hours === null
                        ? "On (no end)"
                        : `On (${String(submittedQueryLog.hours)} h)`
                      : "Off"}
                  </dd>
                </div>
              )}
            </dl>
          )}
        </ChangeError>
        <p>
          <Button isPending={toggle.pending} onPress={toggle.run}>
            {enabled ? "Turn query logging off" : "Turn query logging on"}
          </Button>
        </p>
      </section>
      <section aria-labelledby="zone-ecs">
        <h2 id="zone-ecs">EDNS Client Subnet (ECS)</h2>
        <p>
          {ecsEnabled
            ? "On. Public views of this zone evaluate truncated EDNS Client Subnet prefixes (at most /24 for IPv4 and /56 for IPv6) and return SCOPE PREFIX-LENGTH. Private views always ignore ECS."
            : "Off. Queries for this zone ignore EDNS Client Subnet options and select views strictly by the resolver source IP."}
        </p>
        <ChangeError
          title="Could not change EDNS Client Subnet"
          change={toggleEcs}
          advice="Read the zone before you try again."
          onRead={() => {
            readCurrent(toggleEcs.error, toggleEcs.settle);
          }}
        >
          {ecsConflict !== undefined && (
            <dl className="facts">
              <div>
                <dt>Current ECS</dt>
                <dd>{ecsConflict.ecs_enabled ? "On" : "Off"}</dd>
              </div>
              {submittedEcs !== undefined && (
                <div>
                  <dt>Submitted ECS</dt>
                  <dd>{submittedEcs ? "On" : "Off"}</dd>
                </div>
              )}
            </dl>
          )}
        </ChangeError>
        <p>
          <Button isPending={toggleEcs.pending} onPress={toggleEcs.run}>
            {ecsEnabled ? "Turn ECS off" : "Turn ECS on"}
          </Button>
        </p>
      </section>
      {isPrimary && !isAlias && canManageOptions && canManageGroupsBinding && (
        <section aria-labelledby="zone-record-groups">
          <h2 id="zone-record-groups">Record groups</h2>
          <p>
            Attached record groups are evaluated in order (position 0 wins over position 1). Direct
            zone records take precedence over group records unless a group record uses{" "}
            <code>merge</code> and the direct record does not block group merging. Up to 32 groups
            can be attached.
          </p>
          <GroupWarningsNotice warnings={zone.group_warnings} />
          {isGroupsDisputed("groupsJson") && (
            <p className="field-hint">
              Current value on the server:{" "}
              {(zone.record_groups?.length ?? 0) === 0
                ? "None"
                : (zone.record_groups ?? []).join(", ")}
            </p>
          )}
          {currentRecordGroups.length === 0 ? (
            <p className="muted">No record groups are attached to this zone.</p>
          ) : (
            <ol className="group-order-list" aria-label="Attached record groups">
              {currentRecordGroups.map((groupName, index) => (
                <li key={groupName} className="group-order-item">
                  <span>
                    <Badge tone="neutral">{index}</Badge>{" "}
                    <Link className="code" to={groupPath(groupName)}>
                      <Data value={groupName} />
                    </Link>
                  </span>
                  <div className="row">
                    <Button
                      small
                      aria-label={`Move up ${plain(groupName)}`}
                      isDisabled={index === 0}
                      onPress={() => {
                        const next = [...currentRecordGroups];
                        const prev = next[index - 1];
                        if (prev === undefined) return;
                        next[index - 1] = groupName;
                        next[index] = prev;
                        setCurrentRecordGroups(next);
                      }}
                    >
                      Move up
                    </Button>
                    <Button
                      small
                      aria-label={`Move down ${plain(groupName)}`}
                      isDisabled={index === currentRecordGroups.length - 1}
                      onPress={() => {
                        const next = [...currentRecordGroups];
                        const after = next[index + 1];
                        if (after === undefined) return;
                        next[index + 1] = groupName;
                        next[index] = after;
                        setCurrentRecordGroups(next);
                      }}
                    >
                      Move down
                    </Button>
                    {savedRecordGroups.has(groupName) ? (
                      <Button
                        small
                        aria-label={`Detach ${plain(groupName)}`}
                        isDisabled={groupsDirty}
                        onPress={() => {
                          setDetachingGroup(groupName);
                        }}
                      >
                        Detach…
                      </Button>
                    ) : (
                      <Button
                        small
                        aria-label={`Remove ${plain(groupName)}`}
                        onPress={() => {
                          setCurrentRecordGroups(
                            currentRecordGroups.filter((g) => g !== groupName),
                          );
                        }}
                      >
                        Remove
                      </Button>
                    )}
                  </div>
                </li>
              ))}
            </ol>
          )}
          {groupsDirty && savedRecordGroups.size > 0 && (
            <p className="field-hint">
              Save or discard record group order changes before detaching.
            </p>
          )}
          {groupsResource.loading ? (
            <p className="loading" role="status">
              Loading available record groups…
            </p>
          ) : (
            currentRecordGroups.length < 32 &&
            availableGroupsToAdd.length > 0 && (
              <div className="row">
                <SelectField
                  label="Add record group"
                  value={selectedGroupToAdd}
                  options={availableGroupsToAdd.map((g) => ({ value: g, label: g }))}
                  onChange={setGroupToAdd}
                />
                <Button
                  onPress={() => {
                    if (selectedGroupToAdd === "") return;
                    setCurrentRecordGroups([...currentRecordGroups, selectedGroupToAdd]);
                  }}
                >
                  Add group
                </Button>
              </div>
            )
          )}
          {groupsResource.data?.truncated === true && (
            <p className="field-hint">
              Showing the first {groupsResource.data.items.length} record groups. To attach another
              group, open it under Record groups and use Linked zones.
            </p>
          )}
          <ChangeError
            title="Could not change record groups"
            change={saveRecordGroups}
            advice="Read the zone before you try again."
            onRead={() => {
              readCurrent(saveRecordGroups.error, saveRecordGroups.settle);
            }}
          >
            {groupsConflict !== undefined && (
              <dl className="facts">
                <div>
                  <dt>Current record groups</dt>
                  <dd className="code">
                    {(groupsConflict.record_groups?.length ?? 0) === 0
                      ? "None"
                      : (groupsConflict.record_groups ?? []).join(", ")}
                  </dd>
                </div>
              </dl>
            )}
          </ChangeError>
          <div className="row">
            <Button
              isDisabled={!groupsDirty}
              isPending={saveRecordGroups.pending}
              onPress={saveRecordGroups.run}
            >
              Save record groups
            </Button>
            {groupsDirty && (
              <Button
                look="quiet"
                onPress={() => {
                  setCurrentRecordGroups(zone.record_groups ?? []);
                }}
              >
                Discard order changes
              </Button>
            )}
          </div>
        </section>
      )}
      {isPrimary && (
        <section aria-labelledby="zone-routing">
          <h2 id="zone-routing">Routing, templates and Auto-PTR</h2>
          <p>
            Mirror another zone as a Zone Alias, inherit default records from a template zone, or
            synthesize reverse PTR records dynamically on reverse zones (including signed zones via
            on-the-fly RFC 4470 DNSSEC).
          </p>
          <TextField
            code
            label="Alias of zone"
            placeholder="example.com"
            value={routingValues.aliasOf}
            onChange={(value) => {
              setRouting("aliasOf", value);
            }}
            error={fieldError(saveRoutingOptions.error, "alias_of")}
            hint={
              isRoutingDisputed("aliasOf") ? (
                <>
                  Current value on the server:{" "}
                  {zone.alias_of ? <Data value={zone.alias_of} /> : "None"}
                </>
              ) : (
                "Leave empty to serve this zone's own records. Cannot be combined with Template."
              )
            }
          />
          <TextField
            code
            label="Template zone"
            placeholder="template.example"
            value={routingValues.templateZone}
            onChange={(value) => {
              setRouting("templateZone", value);
            }}
            error={fieldError(saveRoutingOptions.error, "template")}
            hint={
              isRoutingDisputed("templateZone") ? (
                <>
                  Current value on the server:{" "}
                  {zone.template ? <Data value={zone.template} /> : "None"}
                </>
              ) : (
                "Inherit default records from another primary zone unless overridden locally."
              )
            }
          />
          {isReverseZone && (
            <>
              <Checkbox
                label="Enable dynamic Auto-PTR synthesis"
                hint={
                  isRoutingDisputed("autoPtr") ? (
                    <>Current value on the server: {formatAutoPtr(zone.auto_ptr)}</>
                  ) : zone.dnssec !== "unsigned" ? (
                    "DNSSEC is active on this reverse zone: Auto-PTR answers are signed on the fly with RFC 4470 minimally covering NSEC (White Lies)."
                  ) : undefined
                }
                checked={autoPtrDraft.enabled}
                onChange={(checked) => {
                  setAutoPtr({ enabled: checked });
                  if (!checked && autoPtrTtlError !== undefined) setAutoPtrTtlError(undefined);
                }}
              />
              {autoPtrDraft.enabled && (
                <div className="form-grid">
                  <TextField
                    code
                    label="Auto-PTR suffix domain"
                    placeholder="isp.example.net"
                    value={autoPtrDraft.suffix}
                    onChange={(value) => {
                      setAutoPtr({ suffix: value });
                    }}
                  />
                  <TextField
                    code
                    label="Auto-PTR prefix"
                    placeholder="host-"
                    value={autoPtrDraft.prefix}
                    onChange={(value) => {
                      setAutoPtr({ prefix: value });
                    }}
                  />
                  <TextField
                    code
                    label="Auto-PTR separator"
                    placeholder="-"
                    value={autoPtrDraft.separator}
                    onChange={(value) => {
                      setAutoPtr({ separator: value });
                    }}
                  />
                  <TextField
                    code
                    label="Auto-PTR TTL"
                    inputMode="numeric"
                    value={autoPtrDraft.ttl}
                    error={autoPtrTtlError}
                    hint={
                      autoPtrDraft.ttl.trim() === "" ? "Seconds (defaults to 3600)." : undefined
                    }
                    onChange={(value) => {
                      setAutoPtr({ ttl: value });
                      if (autoPtrTtlError !== undefined) setAutoPtrTtlError(undefined);
                    }}
                  />
                </div>
              )}
            </>
          )}
          <ChangeError
            title="Could not change routing options"
            change={saveRoutingOptions}
            advice="Read the zone before you try again."
            onRead={() => {
              readCurrent(saveRoutingOptions.error, saveRoutingOptions.settle);
            }}
          >
            {routingConflict !== undefined && (
              <dl className="facts">
                <div>
                  <dt>Current alias</dt>
                  <dd className="code">
                    {routingConflict.alias_of ? <Data value={routingConflict.alias_of} /> : "None"}
                  </dd>
                </div>
                {submittedRouting !== undefined && (
                  <div>
                    <dt>Submitted alias</dt>
                    <dd className="code">
                      {submittedRouting.aliasOf !== null ? (
                        <Data value={submittedRouting.aliasOf} />
                      ) : (
                        "None"
                      )}
                    </dd>
                  </div>
                )}
                <div>
                  <dt>Current template</dt>
                  <dd className="code">
                    {routingConflict.template ? <Data value={routingConflict.template} /> : "None"}
                  </dd>
                </div>
                {submittedRouting !== undefined && (
                  <div>
                    <dt>Submitted template</dt>
                    <dd className="code">
                      {submittedRouting.template !== null ? (
                        <Data value={submittedRouting.template} />
                      ) : (
                        "None"
                      )}
                    </dd>
                  </div>
                )}
                {isReverseZone && (
                  <>
                    <div>
                      <dt>Current Auto-PTR</dt>
                      <dd>{formatAutoPtr(routingConflict.auto_ptr)}</dd>
                    </div>
                    {submittedRouting?.autoPtr !== undefined && (
                      <div>
                        <dt>Submitted Auto-PTR</dt>
                        <dd>{formatAutoPtr(submittedRouting.autoPtr)}</dd>
                      </div>
                    )}
                  </>
                )}
              </dl>
            )}
          </ChangeError>
          <p>
            <Button
              isPending={saveRoutingOptions.pending}
              onPress={() => {
                if (isReverseZone && autoPtrDraft.enabled) {
                  const parsedTtl = parseAutoPtrTtl(autoPtrDraft.ttl);
                  if (parsedTtl.error !== undefined) {
                    setAutoPtrTtlError(parsedTtl.error);
                    return;
                  }
                }
                setAutoPtrTtlError(undefined);
                saveRoutingOptions.run();
              }}
            >
              Save routing options
            </Button>
          </p>
        </section>
      )}
      <section aria-labelledby="zone-protocol-options">
        <h2 id="zone-protocol-options">DNS protocol options</h2>
        <p>
          Override server-wide zone isolation (confine-to-zone) and RFC 9567 DNS Error Reporting
          (report channel) for this zone, or inherit the server configuration.
        </p>
        <SelectField
          label="Confine answers to this zone"
          value={confineChoice}
          options={[
            { value: "inherit", label: "Inherit server default" },
            { value: "on", label: "On (isolate from other local zones)" },
            { value: "off", label: "Off" },
          ]}
          hint={
            isProtocolDisputed("confineChoice")
              ? `Current value on the server: ${confineLabel(zone.confine_to_zone)}`
              : undefined
          }
          onChange={(value) => {
            setProtocol("confineChoice", value);
          }}
          error={fieldError(saveProtocolOptions.error, "confine_to_zone")}
        />
        <SelectField
          label="DNS error reporting (RFC 9567)"
          value={reportMode}
          options={[
            { value: "inherit", label: "Inherit server default" },
            { value: "off", label: "Disabled for this zone" },
            { value: "custom", label: "Custom monitoring agent domain" },
          ]}
          hint={
            isProtocolDisputed("reportChoice") && reportMode !== "custom" ? (
              <>Current value on the server: {formatReportChannel(zone.report_channel)}</>
            ) : undefined
          }
          onChange={(value) => {
            setProtocol("reportChoice", value === "custom" ? `custom:${reportDomain}` : value);
            if (reportDomainError !== undefined) setReportDomainError(undefined);
          }}
        />
        {reportMode === "custom" && (
          <TextField
            label="Report channel agent domain"
            hint={
              isProtocolDisputed("reportChoice") ? (
                <>Current value on the server: {formatReportChannel(zone.report_channel)}</>
              ) : (
                "Domain name of the RFC 9567 monitoring agent, e.g. agent.example.net."
              )
            }
            value={reportDomain}
            onChange={(value) => {
              setProtocol("reportChoice", `custom:${value}`);
              if (reportDomainError !== undefined) setReportDomainError(undefined);
            }}
            error={reportDomainError ?? fieldError(saveProtocolOptions.error, "report_channel")}
            code
          />
        )}
        <ChangeError
          title="Could not change DNS protocol options"
          change={saveProtocolOptions}
          known={protocolKnown}
          advice="Read the zone before you try again."
          onRead={() => {
            readCurrent(saveProtocolOptions.error, saveProtocolOptions.settle);
          }}
        >
          {protocolConflict !== undefined && (
            <dl className="facts">
              <div>
                <dt>Current confine-to-zone</dt>
                <dd>{confineLabel(protocolConflict.confine_to_zone)}</dd>
              </div>
              {submittedProtocol !== undefined && (
                <div>
                  <dt>Submitted confine-to-zone</dt>
                  <dd>{confineLabel(submittedProtocol.confine)}</dd>
                </div>
              )}
              <div>
                <dt>Current report channel</dt>
                <dd className="code">{formatReportChannel(protocolConflict.report_channel)}</dd>
              </div>
              {submittedProtocol !== undefined && (
                <div>
                  <dt>Submitted report channel</dt>
                  <dd className="code">{formatReportChannel(submittedProtocol.report)}</dd>
                </div>
              )}
            </dl>
          )}
        </ChangeError>
        <p>
          <Button
            isPending={saveProtocolOptions.pending}
            onPress={() => {
              if (reportMode === "custom" && reportDomain.trim() === "") {
                setReportDomainError("Enter a monitoring agent domain name.");
                return;
              }
              setReportDomainError(undefined);
              saveProtocolOptions.run();
            }}
          >
            Save protocol options
          </Button>
        </p>
      </section>
      {account.administrator && (
        <section aria-labelledby="zone-tenant">
          <h2 id="zone-tenant">Tenant assignment</h2>
          <p>
            Assign this zone to a tenant to delegate management and enforce tenant quotas, or leave
            it unassigned as a global zone.
          </p>
          {allTenantsPages.loading ? (
            <p className="loading" role="status">
              Loading tenants…
            </p>
          ) : (
            <SelectField
              label="Tenant"
              value={tenantId}
              options={[
                { value: "", label: "None (global zone)" },
                ...(allTenantsPages.items ?? []).map((t) => ({
                  value: t.slug,
                  label: `${t.slug} — ${plain(t.name)}`,
                })),
              ]}
              onChange={setTenantId}
              error={fieldError(saveTenant.error, "tenant_id")}
            />
          )}
          <ChangeError
            title="Could not change tenant assignment"
            change={saveTenant}
            advice="Read the zone before trying again."
            onRead={() => {
              readCurrent(saveTenant.error, saveTenant.settle);
            }}
          />
          <p>
            <Button
              isDisabled={tenantId === (zone.tenant_id ?? "")}
              isPending={saveTenant.pending}
              onPress={saveTenant.run}
            >
              Save tenant
            </Button>
          </p>
        </section>
      )}
      <section aria-labelledby="zone-import-export">
        <h2 id="zone-import-export">Import, export and clone</h2>
        <p>
          {isPrimary
            ? "Export this zone as a BIND zone file, clone it to a new zone, or import records."
            : "Export this zone as a BIND zone file or clone it to a new primary zone."}
        </p>
        {viewsResource.loading ? (
          <p className="loading" role="status">
            Loading views…
          </p>
        ) : (
          (namedViews.length > 0 || !hasDefaultView) && (
            <SelectField
              label="Target view for import and export"
              value={effectiveTransferView}
              options={[
                ...(hasDefaultView ? [{ value: "", label: "Default" }] : []),
                ...namedViews.map((v) => ({ value: v.name, label: v.name })),
              ]}
              onChange={setImportExportView}
            />
          )
        )}
        {canExportTargetView && (
          <>
            <ChangeError
              title="Could not export zone"
              change={runExport}
              advice="Try exporting the zone again."
            />
            <p>
              <Button isPending={runExport.pending} onPress={runExport.run}>
                Export BIND zone file
              </Button>
            </p>
            {exportedText !== null && (
              <TextAreaField
                label="Exported BIND zone file"
                rows={8}
                readOnly
                value={exportedText}
                onChange={() => undefined}
              />
            )}
          </>
        )}
        {canImportTargetView && (
          <>
            <SelectField
              label="Import format"
              value={importFormat}
              options={[
                { value: "auto", label: "Auto-detect" },
                { value: "bind", label: "BIND zone file (RFC 1035)" },
                { value: "cloudflare", label: "Cloudflare JSON" },
                { value: "route53", label: "AWS Route 53 JSON" },
                { value: "gcp", label: "Google Cloud DNS JSON" },
                { value: "azure", label: "Azure DNS JSON" },
                { value: "technitium", label: "Technitium DNS JSON" },
              ]}
              onChange={(v) => {
                setImportFormat(v as ImportZoneFormat);
              }}
            />
            {(importFormat === "auto" || importFormat === "bind") && (
              <SelectField
                label="Generate directive handling"
                value={importGenerateMode}
                options={[
                  { value: "dynamic", label: "Dynamic rules (default)" },
                  { value: "expand", label: "Expand into static records (up to 4,096)" },
                ]}
                hint="Controls how BIND $GENERATE directives are imported. Dynamic rules require manage_generate and do not populate the zone."
                onChange={(v) => {
                  setImportGenerateMode(v as ImportGenerateMode);
                }}
              />
            )}
            <TextAreaField
              label="Zone file or JSON content"
              rows={6}
              value={importContent}
              onChange={setImportContent}
              hint="Supports $GENERATE directives and ; disabled / ; comment: annotations in BIND format."
            />
            <Checkbox
              label="Overwrite existing non-apex records"
              checked={importOverwrite}
              onChange={setImportOverwrite}
            />
            <ChangeError
              title="Could not import records"
              change={runImport}
              advice="Check the file syntax and try again."
            />
            <div className="row">
              <Button
                isPending={runImport.pending}
                isDisabled={importContent.trim() === ""}
                onPress={() => {
                  runImport.run(true);
                }}
              >
                Validate import (dry run)
              </Button>
              <Button
                look="primary"
                isPending={runImport.pending}
                isDisabled={importContent.trim() === ""}
                onPress={() => {
                  runImport.run(false);
                }}
              >
                Import records
              </Button>
            </div>
            {importResult !== null && (
              <>
                <p className="muted">
                  {importResult.dry_run ? "Dry run" : "Imported"}: {importResult.imported} record
                  set(s)
                  {importResult.generate_rules !== undefined && importResult.generate_rules > 0
                    ? `, ${String(importResult.generate_rules)} $GENERATE rule(s)`
                    : ""}
                  , {importResult.skipped} skipped ({importResult.format}).
                </p>
                {importResult.warnings.length > 0 && (
                  <Notice
                    tone="warning"
                    title={
                      importResult.warnings.length === 1
                        ? "1 import warning"
                        : `${String(importResult.warnings.length)} import warnings`
                    }
                  >
                    <ul>
                      {importResult.warnings.map((w, i) => (
                        <li key={`${String(i)}-${String(w.line ?? "")}`}>
                          {w.line !== undefined && <>Line {w.line}: </>}
                          {w.name !== undefined && (
                            <>
                              <code>
                                <Data value={w.name} />
                              </code>{" "}
                            </>
                          )}
                          {w.type !== undefined && (
                            <>
                              <code>
                                <Data value={w.type} />
                              </code>{" "}
                            </>
                          )}
                          <Data sentence value={w.message} />
                        </li>
                      ))}
                    </ul>
                  </Notice>
                )}
              </>
            )}
          </>
        )}
        {canManageZone && hasDefaultView && (
          <>
            <TextField
              code
              label="Clone to new zone name"
              placeholder="staging.example.net"
              value={cloneTarget}
              onChange={setCloneTarget}
            />
            <ChangeError
              title="Could not clone zone"
              change={runClone}
              advice="Verify the target zone name and try again."
            />
            <p>
              <Button
                isPending={runClone.pending}
                isDisabled={cloneTarget.trim() === ""}
                onPress={runClone.run}
              >
                Clone zone
              </Button>
            </p>
          </>
        )}
      </section>
      {canManageTransfers && (
        <section aria-labelledby="zone-transfers">
          <h2 id="zone-transfers">Zone transfers</h2>
          <p>
            Zone role: <code>{zone.kind}</code>.
            {isSecondary
              ? " Records are transferred from configured primary servers and are read-only locally."
              : zone.kind === "catalog"
                ? " Catalog zones are managed via catalog members. Outbound AXFR/IXFR/XoT/XoQ transfers are refused by default until allow_transfer rules are configured."
                : " Outbound AXFR/IXFR/XoT/XoQ transfers are refused by default until allow_transfer rules are configured."}
          </p>
          {isSecondary ? (
            <>
              <ChangeError
                title="Could not resynchronize zone"
                change={triggerResync}
                advice="Check the primary servers and try again."
              />
              {zoneDisabled && (
                <p className="muted">This zone is disabled. Enable it before resynchronizing.</p>
              )}
              <p>
                <Button
                  isDisabled={zoneDisabled}
                  isPending={triggerResync.pending}
                  onPress={triggerResync.run}
                >
                  Resync now
                </Button>
              </p>
            </>
          ) : (
            <>
              <ChangeError
                title="Could not send NOTIFY"
                change={sendNotify}
                advice="Check the NOTIFY targets and try again."
              />
              {notifyError !== undefined && (
                <Notice tone="danger" alert title="Could not send NOTIFY">
                  <p>
                    <Data sentence value={notifyError} />
                  </p>
                </Notice>
              )}
              {zoneDisabled && (
                <p className="muted">This zone is disabled. Enable it before sending NOTIFY.</p>
              )}
              <p>
                <Button
                  isDisabled={zoneDisabled}
                  isPending={sendNotify.pending}
                  onPress={sendNotify.run}
                >
                  Send NOTIFY
                </Button>
              </p>
            </>
          )}
        </section>
      )}
      {canManageZone && (
        <section aria-labelledby="delete-zone">
          <h2 id="delete-zone">Delete the zone</h2>
          <p>
            Every server stops answering for it, and its records, keys and history are lost.
            Creating it again does not bring them back.
          </p>
          <Button
            look="danger"
            onPress={() => {
              setDeleting(true);
            }}
          >
            Delete zone…
          </Button>
        </section>
      )}
      {deleting && (
        <ConfirmDialog
          title="Delete zone"
          action="Delete zone"
          failure="Could not delete the zone"
          typed={zone.name}
          onClose={() => {
            setDeleting(false);
          }}
          onRead={reload}
          onConfirm={async () => {
            await api.deleteZone(zone);
            // Leaving must not ask about changes to a zone that no longer exists.
            forget();
            notify(
              <>
                Zone <Data value={zone.name} /> deleted.
              </>,
            );
            await navigate("/zones");
          }}
        >
          <p>
            <code>
              <Data value={zone.name} />
            </code>{" "}
            and its {zone.rrset_count} record sets are deleted from every server. This cannot be
            undone.
          </p>
        </ConfirmDialog>
      )}
      {detachingGroup !== undefined && (
        <DetachZoneGroupDialog
          zoneName={zone.name}
          groupName={detachingGroup}
          onClose={() => {
            setDetachingGroup(undefined);
          }}
          onRead={reload}
          onDetached={(materialized) => {
            const detachedName = detachingGroup;
            setDetachingGroup(undefined);
            notify(
              materialized ? (
                <>
                  Detached <Data value={detachedName} /> and materialized its records into this
                  zone.
                </>
              ) : (
                <>
                  Detached <Data value={detachedName} /> from this zone.
                </>
              ),
            );
            reload();
          }}
        />
      )}
    </div>
  );
}

function DetachZoneGroupDialog({
  zoneName,
  groupName,
  onClose,
  onRead,
  onDetached,
}: {
  zoneName: Untrusted;
  groupName: string;
  onClose: () => void;
  onRead: () => void;
  onDetached: (materialized: boolean) => void;
}) {
  const [materialize, setMaterialize] = useState(false);
  const detach = useAction(async () => {
    const res = await api.detachRecordGroup(groupName, {
      targets: [{ zone: raw(zoneName) }],
      materialize,
    });
    onDetached(Boolean(res.materialized));
  });
  const close = () => {
    onClose();
    if (detach.error !== undefined) onRead();
  };
  return (
    <Dialog title="Detach record group" onClose={close}>
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          detach.run();
        }}
      >
        <p>
          Detach{" "}
          <code>
            <Data value={groupName} />
          </code>{" "}
          from{" "}
          <code>
            <Data value={zoneName} />
          </code>
          ?
        </p>
        <Checkbox
          label="Materialize records into this zone"
          hint="Copies the effective records currently supplied by this group into direct record sets on this zone in the same atomic batch."
          checked={materialize}
          onChange={setMaterialize}
        />
        <ChangeError
          title="Could not detach record group"
          change={detach}
          advice="Read the zone to see whether the group is still attached, or try again."
        />
        <div className="dialog-actions">
          <Button onPress={close}>Cancel</Button>
          <Button
            type="submit"
            look={materialize ? "primary" : "danger"}
            isPending={detach.pending}
          >
            {materialize ? "Detach and materialize" : "Detach"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
