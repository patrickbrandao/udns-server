import { Fragment, useEffect, useState } from "react";
import { Link } from "react-router";
import {
  api,
  ApiError,
  currentGroupPermission,
  currentPermission,
  fieldError,
} from "../api/client";
import type {
  CapabilityName,
  GroupPermission,
  GroupRole,
  Permission,
  PermissionInput,
  RecordGroup,
  ViewPermissionInput,
  ViewRole,
  ViewsMode,
  Zone,
  ZoneCapabilities,
  ZoneRole,
} from "../api/types";
import { useAction } from "../hooks/useAction";
import { usePages } from "../hooks/usePages";
import { ChangeError, PagesView } from "../ui/Async";
import { Badge } from "../ui/Badge";
import { Button } from "../ui/Button";
import { Data } from "../ui/Data";
import { Checkbox, Radios, SelectField, TextField } from "../ui/fields";
import { useNotify } from "../ui/notifications";
import { Cell, HeaderCell, Row, Table } from "../ui/Table";
import { useUnsaved } from "../ui/unsaved";
import { exact, keyOf, plain, raw, type AnyText, type Untrusted } from "../untrusted";
import { groupPath } from "./groups/path";
import {
  parseRuleDrafts,
  RecordRulesEditor,
  rulesToDrafts,
  type RuleDraft,
} from "./RecordRulesEditor";
import { zonePath } from "./zone/path";

export const ALL_CAPABILITIES: readonly {
  key: CapabilityName;
  label: string;
  hint: string;
}[] = [
  { key: "manage_dnssec", label: "Manage DNSSEC", hint: "Enable, roll over, and disable DNSSEC." },
  {
    key: "manage_views",
    label: "Manage views",
    hint: "Create, edit, and delete named views.",
  },
  {
    key: "manage_transfers",
    label: "Manage transfers",
    hint: "Configure transfers, resync, and send NOTIFY.",
  },
  { key: "manage_tsig", label: "Manage TSIG keys", hint: "List, create, and delete TSIG keys." },
  {
    key: "manage_groups_binding",
    label: "Bind record groups",
    hint: "Attach and detach record groups on zones or views.",
  },
  {
    key: "manage_generate",
    label: "Manage $GENERATE",
    hint: "Manage $GENERATE template rules.",
  },
  {
    key: "manage_options",
    label: "Manage zone options",
    hint: "Change zone options, query log, and ECS settings.",
  },
  {
    key: "manage_certificates",
    label: "Manage certificates",
    hint: "Configure automatic TLS certificates, upload manual certs, renew, revoke, and manage zone keys.",
  },
  {
    key: "download_certificates",
    label: "Download certificates",
    hint: "Download certificate private keys and bundles (implies download access on viewer/editor).",
  },
];

export const EMPTY_CAPABILITIES: ZoneCapabilities = {
  manage_dnssec: false,
  manage_views: false,
  manage_transfers: false,
  manage_tsig: false,
  manage_groups_binding: false,
  manage_generate: false,
  manage_options: false,
  manage_certificates: false,
  download_certificates: false,
};

export function defaultCapsForRole(role: ZoneRole): ZoneCapabilities {
  if (role === "zone_admin") {
    return {
      manage_dnssec: true,
      manage_views: true,
      manage_transfers: true,
      manage_tsig: true,
      manage_groups_binding: true,
      manage_generate: true,
      manage_options: true,
      manage_certificates: true,
      download_certificates: true,
    };
  }
  if (role === "editor") {
    return {
      ...EMPTY_CAPABILITIES,
      manage_tsig: true,
      manage_groups_binding: true,
    };
  }
  return { ...EMPTY_CAPABILITIES };
}

function capsEqual(a: ZoneCapabilities, b: ZoneCapabilities): boolean {
  return ALL_CAPABILITIES.every((c) => Boolean(a[c.key]) === Boolean(b[c.key]));
}

const quickZoneRoles = [
  { value: "viewer", label: "Viewer: only reads" },
  { value: "editor", label: "Editor: changes records" },
  { value: "zone_admin", label: "Zone administrator: manages zone" },
] as const;

const fullZoneRoles = [
  { value: "none", label: "None (specific views only)" },
  { value: "viewer", label: "Viewer: only reads" },
  { value: "editor", label: "Editor: changes records" },
  { value: "zone_admin", label: "Zone administrator: manages zone" },
] as const;

const viewRoleOptions = [
  { value: "none", label: "None" },
  { value: "viewer", label: "Viewer" },
  { value: "editor", label: "Editor" },
] as const;

const groupRoleOptions = [
  { value: "viewer", label: "Viewer: only reads" },
  { value: "editor", label: "Editor: changes records" },
  { value: "group_admin", label: "Group administrator: manages group" },
] as const;

const nameOf = (typed: string) => raw(typed.trim().toLowerCase());

function summarizeCapabilities(permission: Permission): string {
  const caps = permission.capabilities ?? defaultCapsForRole(permission.role);
  const enabled = ALL_CAPABILITIES.filter((c) => caps[c.key]).map((c) => c.label);
  const rulesCount = permission.record_rules?.length ?? 0;
  const parts: string[] = [];
  if (enabled.length === ALL_CAPABILITIES.length) {
    parts.push("All");
  } else if (enabled.length > 0) {
    parts.push(`${String(enabled.length)} enabled`);
  }
  if (rulesCount > 0) {
    parts.push(`${String(rulesCount)} ${rulesCount === 1 ? "rule" : "rules"}`);
  }
  return parts.length === 0 ? "None" : parts.join(" · ");
}

function ViewsSummary({ permission }: { permission: Permission }) {
  if ((permission.views_mode ?? "all") !== "explicit") {
    return <>All views</>;
  }
  const entries = permission.views ?? [];
  if (entries.length === 0) return <>Specific views</>;
  return (
    <span className="view-summary">
      {entries.map((entry, idx) => (
        <Fragment key={entry.view}>
          {idx > 0 && ", "}
          {entry.view === "@default" ? (
            <>Default: {entry.role}</>
          ) : (
            <>
              <code>
                <Data value={entry.view} />
              </code>
              : {entry.role}
            </>
          )}
        </Fragment>
      ))}
    </span>
  );
}

export interface ZonePermissionsSectionProps {
  username: Untrusted;
  /** Optional tenant scope: filters displayed zones and offers tenant zones as choices. */
  allowedZones?: readonly Zone[];
  /** True while `allowedZones` is still loading. */
  loadingZones?: boolean;
  /** Heading id (unique when rendered multiple times or inside a dialog). */
  headingId?: string;
  /** Heading level label override. */
  heading?: string;
}

/** Expandable matrix of zone, view, capability, and record-rule permissions (specs/022). */
export function ZonePermissionsSection({
  username,
  allowedZones,
  loadingZones = false,
  headingId = "permissions",
  heading = "Zone & view permissions",
}: ZonePermissionsSectionProps) {
  const notify = useNotify();
  const pages = usePages(`permissions/${keyOf(username)}`, (cursor, signal) =>
    api.permissions(username, cursor, signal),
  );
  const [zone, setZone] = useState("");
  const [role, setRole] = useState<ZoneRole>("viewer");
  const [empty, setEmpty] = useState(false);
  const [configuring, setConfiguring] = useState<string | null>(null);
  useUnsaved(zone.trim() === "" ? undefined : `The access to ${plain(zone.trim())}`);

  const [adding, setAdding] = useState(false);
  const set = useAction(
    async (name: AnyText, next: ZoneRole | PermissionInput, current: Permission | null) => {
      setAdding(current === null);
      await api.setPermission(username, name, next, current);
      if (current === null) setZone((typed) => (nameOf(typed) === raw(name) ? "" : typed));
      const nextRole = typeof next === "string" ? next : next.role;
      notify(
        <>
          <Data value={username} /> is now {nextRole} in <Data value={name} />.
        </>,
      );
      pages.reload();
    },
  );
  const remove = useAction(async (permission: Permission) => {
    await api.deletePermission(username, permission);
    if (configuring === keyOf(permission.zone)) setConfiguring(null);
    notify(
      <>
        <Data value={username} /> no longer reaches <Data value={permission.zone} />.
      </>,
    );
    pages.reload();
  });

  const readZones = pages.hasMore
    ? "The list above may be old, and does not have every zone: read it before you try again."
    : "The list above may be old: read it before you try again.";
  const noZone = adding && set.error instanceof ApiError && set.error.code === "not_found";
  const zoneProblem = empty
    ? "Enter the name of a zone."
    : noZone
      ? "There is no zone with this name, or the account was deleted."
      : undefined;

  const allowedSet = allowedZones ? new Set(allowedZones.map((z) => keyOf(z.name))) : null;
  const filterItems = (items: Permission[]) =>
    allowedSet ? items.filter((p) => allowedSet.has(keyOf(p.zone))) : items;

  const activePermission =
    configuring === null
      ? undefined
      : (pages.items ?? []).find((p) => keyOf(p.zone) === configuring);

  return (
    <section aria-labelledby={headingId}>
      <h2 id={headingId}>{heading}</h2>
      <PagesView
        what="permissions"
        pages={pages}
        empty={<p>This account reaches no zone yet. Give it one below.</p>}
      >
        {(allPermissions) => {
          const permissions = filterItems(allPermissions);
          if (permissions.length === 0) {
            return <p>This account reaches no zone in this scope yet. Give it one below.</p>;
          }
          return (
            <Table
              label="Zone and view permissions"
              columns={["Zone", "Role", "Views", "Capabilities", "Actions"]}
            >
              {permissions.map((permission) => {
                const zKey = keyOf(permission.zone);
                const isOpen = configuring === zKey;
                const capsMatchDefault =
                  permission.capabilities === undefined ||
                  capsEqual(permission.capabilities, defaultCapsForRole(permission.role));
                const simpleSwitch =
                  (permission.role === "viewer" || permission.role === "editor") &&
                  (permission.views_mode ?? "all") === "all" &&
                  (permission.record_rules?.length ?? 0) === 0 &&
                  capsMatchDefault;
                const other: ZoneRole = permission.role === "editor" ? "viewer" : "editor";
                return (
                  <Row key={zKey}>
                    <HeaderCell className="code">
                      <Link to={zonePath(permission.zone)}>
                        <Data value={permission.zone} />
                      </Link>
                    </HeaderCell>
                    <Cell label="Role">
                      <Badge tone={permission.role === "none" ? "neutral" : "info"}>
                        {permission.role}
                      </Badge>
                    </Cell>
                    <Cell label="Views">
                      <ViewsSummary permission={permission} />
                    </Cell>
                    <Cell label="Capabilities">{summarizeCapabilities(permission)}</Cell>
                    <Cell className="cell-actions">
                      <Button
                        small
                        aria-expanded={isOpen}
                        aria-label={
                          isOpen
                            ? `Close ${plain(permission.zone)}`
                            : `Configure ${plain(permission.zone)}`
                        }
                        onPress={() => {
                          setConfiguring(isOpen ? null : zKey);
                        }}
                      >
                        {isOpen ? "Close" : "Configure"}
                      </Button>
                      {simpleSwitch && (
                        <Button
                          small
                          aria-label={`Make ${other} in ${plain(permission.zone)}`}
                          onPress={() => {
                            set.run(permission.zone, other, permission);
                          }}
                        >
                          Make {other}
                        </Button>
                      )}
                      <Button
                        small
                        aria-label={`Remove access to ${plain(permission.zone)}`}
                        onPress={() => {
                          remove.run(permission);
                        }}
                      >
                        Remove
                      </Button>
                    </Cell>
                  </Row>
                );
              })}
            </Table>
          );
        }}
      </PagesView>
      {activePermission !== undefined && (
        <ZonePermissionEditor
          key={keyOf(activePermission.zone)}
          username={username}
          permission={activePermission}
          onClose={() => {
            setConfiguring(null);
          }}
          onSaved={() => {
            setConfiguring(null);
            pages.reload();
          }}
          onRead={pages.reload}
        />
      )}
      <ChangeError
        title="Could not remove the access"
        change={remove}
        advice={readZones}
        onRead={() => {
          remove.settle();
          pages.reload();
        }}
      />
      <ChangeError
        title="Could not change the access"
        change={set}
        known={zoneProblem !== undefined}
        advice={readZones}
        onRead={() => {
          set.settle();
          pages.reload();
        }}
      />
      {allowedZones !== undefined && loadingZones ? (
        <p className="loading" role="status">
          Loading tenant zones…
        </p>
      ) : allowedZones?.length === 0 ? (
        <p className="muted">No zones are assigned to this tenant yet.</p>
      ) : (
        <form
          noValidate
          className="inline-form"
          onSubmit={(e) => {
            e.preventDefault();
            const name = exact(nameOf(zone));
            setEmpty(name === "");
            if (name !== "") {
              set.run(name, role, pages.items?.find((p) => raw(p.zone) === raw(name)) ?? null);
            }
          }}
        >
          {allowedZones !== undefined ? (
            <SelectField
              label="Give access to the zone"
              value={zone}
              options={[
                { value: "", label: "Select a zone…" },
                ...allowedZones.map((z) => ({ value: exact(z.name), label: plain(z.name) })),
              ]}
              onChange={(value) => {
                setZone(value);
                if (empty) setEmpty(false);
              }}
              error={zoneProblem}
            />
          ) : (
            <TextField
              code
              label="Give access to the zone"
              placeholder="example.net"
              value={zone}
              onChange={(value) => {
                setZone(value);
                if (empty) setEmpty(false);
              }}
              error={zoneProblem}
            />
          )}
          <SelectField
            label="As"
            value={role}
            options={quickZoneRoles}
            onChange={(value) => {
              setRole(value as ZoneRole);
            }}
          />
          <Button type="submit" isPending={set.pending}>
            Give access
          </Button>
        </form>
      )}
    </section>
  );
}

interface ZonePermissionEditorProps {
  username: Untrusted;
  permission: Permission;
  onClose: () => void;
  onSaved: () => void;
  onRead: () => void;
}

function ZonePermissionEditor({
  username,
  permission,
  onClose,
  onSaved,
  onRead,
}: ZonePermissionEditorProps) {
  const notify = useNotify();
  const [base, setBase] = useState<Permission>(permission);
  const [pendingResync, setPendingResync] = useState(false);
  const [role, setRole] = useState<ZoneRole>(permission.role);
  const [viewsMode, setViewsMode] = useState<ViewsMode>(permission.views_mode ?? "all");
  const [viewRoles, setViewRoles] = useState<Record<string, ViewRole>>(() => {
    const initial: Record<string, ViewRole> = { "@default": "none" };
    for (const v of permission.views ?? []) {
      initial[v.view] = v.role;
    }
    if ((permission.views_mode ?? "all") === "all") {
      initial["@default"] =
        permission.role === "editor" || permission.role === "zone_admin"
          ? "editor"
          : permission.role === "viewer"
            ? "viewer"
            : "none";
    }
    return initial;
  });
  const [discoveredViews, setDiscoveredViews] = useState<string[]>([]);
  const [manualView, setManualView] = useState("");
  const [manualViewError, setManualViewError] = useState<string>();
  const [caps, setCaps] = useState<ZoneCapabilities>(() =>
    permission.capabilities ? { ...permission.capabilities } : defaultCapsForRole(permission.role),
  );
  const [rules, setRules] = useState<RuleDraft[]>(() => rulesToDrafts(permission.record_rules));
  const [validationError, setValidationError] = useState<string>();

  if (pendingResync && permission.version !== base.version) {
    setPendingResync(false);
    setBase(permission);
  }

  // Load existing named views of the zone when editing in explicit mode.
  useEffect(() => {
    if (viewsMode !== "explicit") return;
    const controller = new AbortController();
    api
      .listViews(permission.zone, controller.signal)
      .then((res) => {
        setDiscoveredViews(res.items.map((v) => v.name));
      })
      .catch(() => {
        // Ignore view discovery errors (the admin can still add names manually).
      });
    return () => {
      controller.abort();
    };
  }, [permission.zone, viewsMode]);

  const handleRoleChange = (nextRole: ZoneRole) => {
    setRole(nextRole);
    setValidationError(undefined);
    if (nextRole === "none") {
      setViewsMode("explicit");
      setCaps({ ...EMPTY_CAPABILITIES });
    } else if (nextRole === "viewer") {
      setCaps({ ...EMPTY_CAPABILITIES });
    } else {
      setCaps(defaultCapsForRole(nextRole));
    }
  };

  const namedViewKeys = [
    ...new Set([...discoveredViews, ...Object.keys(viewRoles).filter((k) => k !== "@default")]),
  ].sort();

  const canHaveCaps = role === "editor" || role === "zone_admin";
  const canHaveDownloadCap = canHaveCaps || role === "viewer";

  const save = useAction(async () => {
    const parsedRules = parseRuleDrafts(rules);
    if (parsedRules.error !== undefined) {
      setValidationError(parsedRules.error);
      return;
    }
    let viewsPayload: ViewPermissionInput[] | undefined;
    if (viewsMode === "explicit") {
      const list: ViewPermissionInput[] = [
        { view: "@default", role: viewRoles["@default"] ?? "none" },
      ];
      for (const name of namedViewKeys) {
        const assigned = viewRoles[name] ?? "none";
        if (assigned !== "none" || Object.hasOwn(viewRoles, name)) {
          list.push({ view: name, role: assigned });
        }
      }
      const anyVisible = list.some((v) => v.role === "viewer" || v.role === "editor");
      if (role === "none" && !anyVisible) {
        setValidationError(
          "When base role is none, grant Viewer or Editor access to at least one view.",
        );
        return;
      }
      viewsPayload = list;
    } else if (role === "none") {
      setValidationError("Base role none requires Specific views mode.");
      return;
    }
    setValidationError(undefined);
    const effectiveCaps: ZoneCapabilities = {
      ...caps,
      ...(caps.manage_certificates ? { download_certificates: true } : {}),
    };
    const input: PermissionInput = {
      role,
      views_mode: viewsMode,
      ...(viewsPayload === undefined ? {} : { views: viewsPayload }),
      ...(canHaveCaps
        ? { capabilities: effectiveCaps }
        : role === "viewer" && caps.download_certificates
          ? { capabilities: { ...EMPTY_CAPABILITIES, download_certificates: true } }
          : {}),
      ...(parsedRules.rules.length > 0
        ? { record_rules: parsedRules.rules }
        : { record_rules: [] }),
    };
    await api.setPermission(username, base.zone, input, base);
    notify(
      <>
        Granular permissions for <Data value={username} /> in <Data value={base.zone} /> saved.
      </>,
    );
    onSaved();
  });

  const conflict = currentPermission(save.error);

  const addNamedView = () => {
    const trimmed = manualView.trim().toLowerCase();
    if (trimmed === "default") {
      setManualViewError("The name default is reserved for the default view.");
      return;
    }
    if (!/^[a-z0-9][a-z0-9_-]{0,62}$/.test(trimmed)) {
      setManualViewError(
        "Start with a lowercase letter or digit and use only lowercase letters, digits, hyphens, and underscores (e.g. corp_internal).",
      );
      return;
    }
    setManualViewError(undefined);
    setViewRoles((prev) => ({
      ...prev,
      [trimmed]: prev[trimmed] ?? "viewer",
    }));
    setManualView("");
  };

  return (
    <div
      className="permission-panel stack"
      role="region"
      aria-label={`Configure ${plain(permission.zone)}`}
    >
      <div className="toolbar">
        <h3 className="toolbar-text">
          Configure access to{" "}
          <span className="code">
            <Data value={permission.zone} />
          </span>
        </h3>
        <Button small onPress={onClose}>
          Close
        </Button>
      </div>
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          save.run();
        }}
      >
        <SelectField
          label="Base role"
          value={role}
          options={fullZoneRoles}
          onChange={(value) => {
            handleRoleChange(value as ZoneRole);
          }}
          error={fieldError(save.error, "role")}
        />
        <Radios
          legend="Views access"
          value={viewsMode}
          options={[
            {
              value: "all",
              label: "All views",
              disabled: role === "none",
              hint:
                role === "none"
                  ? "Unavailable when base role is none."
                  : "Applies the base role to the default view and every named view.",
            },
            {
              value: "explicit",
              label: "Specific views",
              hint: "Set Viewer, Editor, or None independently for the default view and named views.",
            },
          ]}
          onChange={(value) => {
            if (role === "none" && value === "all") return;
            setViewsMode(value as ViewsMode);
            setValidationError(undefined);
          }}
        />
        {viewsMode === "explicit" && (
          <fieldset className="views-matrix stack-tight">
            <legend>Per-view roles</legend>
            <div className="view-matrix-row">
              <span className="view-matrix-name">
                <strong>Default view</strong> (<code>@default</code>)
              </span>
              <SelectField
                label="Default view role"
                value={viewRoles["@default"] ?? "none"}
                options={viewRoleOptions}
                onChange={(value) => {
                  setViewRoles((prev) => ({ ...prev, "@default": value as ViewRole }));
                }}
              />
            </div>
            {namedViewKeys.map((viewName) => (
              <div key={viewName} className="view-matrix-row">
                <span className="view-matrix-name code">
                  <Data value={viewName} />
                </span>
                <SelectField
                  label={`Role for view ${plain(viewName)}`}
                  value={viewRoles[viewName] ?? "none"}
                  options={viewRoleOptions}
                  onChange={(value) => {
                    setViewRoles((prev) => ({ ...prev, [viewName]: value as ViewRole }));
                  }}
                />
              </div>
            ))}
            <div className="inline-form">
              <TextField
                code
                label="Add named view"
                placeholder="corp-internal"
                value={manualView}
                onChange={(value) => {
                  setManualView(value);
                  if (manualViewError) setManualViewError(undefined);
                }}
                error={manualViewError}
              />
              <Button small onPress={addNamedView}>
                Add view
              </Button>
            </div>
            {fieldError(save.error, "views") !== undefined && (
              <p className="field-error" role="alert">
                <Data value={fieldError(save.error, "views") ?? ""} />
              </p>
            )}
          </fieldset>
        )}
        <fieldset className="caps-grid" disabled={!canHaveDownloadCap}>
          <legend>Zone capabilities</legend>
          {!canHaveDownloadCap && (
            <p className="hint">Capabilities require Viewer, Editor, or Zone administrator role.</p>
          )}
          {role === "viewer" && (
            <p className="hint">
              Viewer role only allows the Download certificates capability; administrative
              capabilities require Editor or Zone administrator.
            </p>
          )}
          <div className="caps-list">
            {ALL_CAPABILITIES.map((cap) => {
              const allowed =
                cap.key === "download_certificates" ? canHaveDownloadCap : canHaveCaps;
              const impliedByManage =
                cap.key === "download_certificates" &&
                canHaveCaps &&
                Boolean(caps.manage_certificates);
              return (
                <Checkbox
                  key={cap.key}
                  label={cap.label}
                  hint={
                    impliedByManage ? "Implied while Manage certificates is enabled." : cap.hint
                  }
                  disabled={!allowed || impliedByManage}
                  checked={allowed && (Boolean(caps[cap.key]) || impliedByManage)}
                  onChange={(checked) => {
                    setCaps((prev) => ({
                      ...prev,
                      [cap.key]: checked,
                      ...(cap.key === "manage_certificates" && checked
                        ? { download_certificates: true }
                        : {}),
                    }));
                  }}
                />
              );
            })}
          </div>
          {fieldError(save.error, "capabilities") !== undefined && (
            <p className="field-error" role="alert">
              <Data value={fieldError(save.error, "capabilities") ?? ""} />
            </p>
          )}
        </fieldset>
        <RecordRulesEditor
          drafts={rules}
          onChange={setRules}
          error={fieldError(save.error, "record_rules")}
        />
        {validationError !== undefined && (
          <p className="field-error" role="alert">
            {validationError}
          </p>
        )}
        <ChangeError
          title="Could not save the permissions"
          change={save}
          advice="What you typed is kept. Read the current permission from the server, then save again."
          onRead={() => {
            if (conflict !== undefined) {
              setBase(conflict);
              setPendingResync(false);
            } else if (permission.version !== base.version) {
              setBase(permission);
              setPendingResync(false);
            } else {
              setPendingResync(true);
            }
            save.settle();
            onRead();
          }}
        >
          {conflict !== undefined && (
            <dl className="facts">
              <div>
                <dt>Current role on server</dt>
                <dd>{conflict.role}</dd>
              </div>
              <div>
                <dt>Current views on server</dt>
                <dd>
                  <ViewsSummary permission={conflict} />
                </dd>
              </div>
              <div>
                <dt>Current capabilities on server</dt>
                <dd>{summarizeCapabilities(conflict)}</dd>
              </div>
            </dl>
          )}
        </ChangeError>
        <div className="row">
          <Button type="submit" look="primary" isPending={save.pending}>
            Save permissions
          </Button>
          <Button onPress={onClose}>Cancel</Button>
        </div>
      </form>
    </div>
  );
}

export interface GroupPermissionsSectionProps {
  username: Untrusted;
  allowedGroups?: readonly RecordGroup[];
  /** True while `allowedGroups` is still loading. */
  loadingGroups?: boolean;
  headingId?: string;
  heading?: string;
}

/** Record group permissions for an account (`viewer` / `editor` / `group_admin`, specs/022). */
export function GroupPermissionsSection({
  username,
  allowedGroups,
  loadingGroups = false,
  headingId = "group-permissions",
  heading = "Record group permissions",
}: GroupPermissionsSectionProps) {
  const notify = useNotify();
  const pages = usePages(`group-permissions/${keyOf(username)}`, (cursor, signal) =>
    api.listGroupPermissions(username, cursor, signal),
  );
  const [group, setGroup] = useState("");
  const [role, setRole] = useState<GroupRole>("viewer");
  const [empty, setEmpty] = useState(false);

  const set = useAction(async (name: AnyText, next: GroupRole, current: GroupPermission | null) => {
    await api.setGroupPermission(username, name, next, current);
    if (current === null) setGroup("");
    notify(
      <>
        <Data value={username} /> is now {next} in record group <Data value={name} />.
      </>,
    );
    pages.reload();
  });

  const remove = useAction(async (permission: GroupPermission) => {
    await api.deleteGroupPermission(username, permission);
    notify(
      <>
        <Data value={username} /> no longer reaches record group <Data value={permission.group} />.
      </>,
    );
    pages.reload();
  });

  const allowedSet = allowedGroups ? new Set(allowedGroups.map((g) => keyOf(g.name))) : null;
  const filterItems = (items: GroupPermission[]) =>
    allowedSet ? items.filter((gp) => allowedSet.has(keyOf(gp.group))) : items;

  const noGroup = set.error instanceof ApiError && set.error.code === "not_found";
  const groupConflict = currentGroupPermission(set.error ?? remove.error);
  const groupProblem = empty
    ? "Enter the name of a record group."
    : noGroup
      ? "There is no record group with this name, or it is outside your scope."
      : undefined;

  return (
    <section aria-labelledby={headingId}>
      <h2 id={headingId}>{heading}</h2>
      <PagesView
        what="record group permissions"
        pages={pages}
        empty={<p>This account has no direct record group permissions yet.</p>}
      >
        {(allPermissions) => {
          const permissions = filterItems(allPermissions);
          if (permissions.length === 0) {
            return <p>This account has no direct record group permissions in this scope yet.</p>;
          }
          return (
            <Table label="Record group permissions" columns={["Record group", "Role", "Actions"]}>
              {permissions.map((gp) => (
                <Row key={keyOf(gp.group)}>
                  <HeaderCell className="code">
                    <Link to={groupPath(gp.group)}>
                      <Data value={gp.group} />
                    </Link>
                  </HeaderCell>
                  <Cell label="Role">
                    <SelectField
                      label={`Role in record group ${plain(gp.group)}`}
                      value={gp.role}
                      disabled={set.pending || remove.pending}
                      options={groupRoleOptions}
                      onChange={(value) => {
                        set.run(gp.group, value as GroupRole, gp);
                      }}
                    />
                  </Cell>
                  <Cell className="cell-actions">
                    <Button
                      small
                      aria-label={`Remove access to record group ${plain(gp.group)}`}
                      onPress={() => {
                        remove.run(gp);
                      }}
                    >
                      Remove
                    </Button>
                  </Cell>
                </Row>
              ))}
            </Table>
          );
        }}
      </PagesView>
      <ChangeError
        title="Could not change the record group permission"
        change={set}
        known={groupProblem !== undefined}
        advice="Read the list again before retrying."
        onRead={() => {
          set.settle();
          pages.reload();
        }}
      >
        {groupConflict !== undefined && (
          <p>
            Current role on the server for <Data value={groupConflict.group} />:{" "}
            <strong>{groupConflict.role}</strong>.
          </p>
        )}
      </ChangeError>
      <ChangeError
        title="Could not remove the record group permission"
        change={remove}
        advice="Read the list again before retrying."
        onRead={() => {
          remove.settle();
          pages.reload();
        }}
      >
        {groupConflict !== undefined && remove.error !== undefined && (
          <p>
            Current role on the server for <Data value={groupConflict.group} />:{" "}
            <strong>{groupConflict.role}</strong>.
          </p>
        )}
      </ChangeError>
      {allowedGroups !== undefined && loadingGroups ? (
        <p className="loading" role="status">
          Loading tenant record groups…
        </p>
      ) : allowedGroups?.length === 0 ? (
        <p className="muted">No record groups are assigned to this tenant yet.</p>
      ) : (
        <form
          noValidate
          className="inline-form"
          onSubmit={(e) => {
            e.preventDefault();
            const name = exact(nameOf(group));
            setEmpty(name === "");
            if (name !== "") {
              set.run(name, role, pages.items?.find((gp) => raw(gp.group) === raw(name)) ?? null);
            }
          }}
        >
          {allowedGroups !== undefined ? (
            <SelectField
              label="Record group"
              value={group}
              options={[
                { value: "", label: "Select a record group…" },
                ...allowedGroups.map((g) => ({ value: exact(g.name), label: plain(g.name) })),
              ]}
              onChange={(value) => {
                setGroup(value);
                if (empty) setEmpty(false);
              }}
              error={groupProblem}
            />
          ) : (
            <TextField
              code
              label="Record group"
              placeholder="std-site-01"
              value={group}
              onChange={(value) => {
                setGroup(value);
                if (empty) setEmpty(false);
              }}
              error={groupProblem}
            />
          )}
          <SelectField
            label="Group role"
            value={role}
            options={groupRoleOptions}
            onChange={(value) => {
              setRole(value as GroupRole);
            }}
          />
          <Button type="submit" isPending={set.pending}>
            Give group access
          </Button>
        </form>
      )}
    </section>
  );
}
