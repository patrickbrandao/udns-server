import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import {
  api,
  ApiError,
  currentTenant,
  currentTenantMember,
  fieldError,
  mayBeDone,
} from "../api/client";
import { isProblem } from "../api/problem";
import type {
  RecordGroup,
  Tenant,
  TenantMember,
  TenantRole,
  TenantUpdate,
  Zone,
} from "../api/types";
import { useAction } from "../hooks/useAction";
import { useEdits } from "../hooks/useEdits";
import { usePages } from "../hooks/usePages";
import { useResource, type Resource } from "../hooks/useResource";
import { Page } from "../layout/Page";
import { useAccount } from "../session/context";
import { ChangeError, PagesView, ResourceView } from "../ui/Async";
import { Badge } from "../ui/Badge";
import { Button } from "../ui/Button";
import { Data, DataList } from "../ui/Data";
import { Dialog } from "../ui/Dialog";
import { Checkbox, SelectField, TextAreaField, TextField } from "../ui/fields";
import { Notice } from "../ui/Notice";
import { useNotify } from "../ui/notifications";
import { Cell, HeaderCell, Row, Table } from "../ui/Table";
import { Time } from "../ui/Timestamp";
import { useUnsaved, useUnsavedRegistry } from "../ui/unsaved";
import { exact, keyOf, plain, raw } from "../untrusted";
import { fetchRecordGroupOptions, groupPath } from "./groups/path";
import { GroupPermissionsSection, ZonePermissionsSection } from "./PermissionsMatrix";
import { zonePath } from "./zone/path";

const tenantRoleOptions = [
  { value: "tenant_viewer", label: "Tenant viewer" },
  { value: "tenant_editor", label: "Tenant editor" },
  { value: "tenant_admin", label: "Tenant administrator" },
] as const;

function formatLimit(n: number): string {
  return n === 0 ? "Unlimited" : String(n);
}

function parseQuota(text: string, label: string): { value?: number; error?: string } {
  const trimmed = text.trim();
  if (trimmed === "") return { value: 0 };
  if (!/^\d{1,9}$/.test(trimmed)) {
    return { error: `${label} must be 0 (unlimited) or a positive whole number.` };
  }
  return { value: Number(trimmed) };
}

function parseSuffixes(text: string): string[] {
  return text
    .split(/[\s,]+/)
    .map((s) =>
      s
        .trim()
        .toLowerCase()
        .replace(/^\.+|\.+$/g, ""),
    )
    .filter((s) => s !== "");
}

async function fetchTenantResources(
  slug: string,
  signal: AbortSignal,
): Promise<{ zones: Zone[]; groups: RecordGroup[] }> {
  const zones: Zone[] = [];
  let cursor: string | null = null;
  for (let page = 0; page < 10; page++) {
    const res = await api.zones("", cursor, signal);
    zones.push(...res.items.filter((z) => z.tenant_id === slug));
    if (res.next_cursor === null) break;
    cursor = res.next_cursor;
  }
  let groups: RecordGroup[] = [];
  try {
    const res = await fetchRecordGroupOptions(signal, 10);
    groups = res.items.filter((g) => g.tenant_id === slug);
  } catch {
    // Callers with no record group access still see the tenant and its zones.
  }
  return { zones, groups };
}

/** One tenant: facts, quotas, members, delegated member permissions, and assigned resources. */
export function TenantPage() {
  const { tenant: slug = "" } = useParams();
  const account = useAccount();
  const resource = useResource(`tenant/${slug}`, (signal) => api.getTenant(slug, signal));

  if (resource.error instanceof ApiError && resource.error.status === 404) {
    return (
      <Page title="Tenant not found">
        <p>
          There is no tenant{" "}
          <code>
            <Data value={slug} />
          </code>
          , or your account cannot see it.
        </p>
        <p>
          <Link to="/tenants">Go to tenants</Link>
        </p>
      </Page>
    );
  }

  return (
    <Page
      title={`Tenant ${plain(slug)}`}
      heading={
        <>
          Tenant{" "}
          <span className="code">
            <Data value={slug} />
          </span>
        </>
      }
    >
      <ResourceView what="the tenant" resource={resource}>
        {(tenant) => <TenantContent tenant={tenant} resource={resource} account={account} />}
      </ResourceView>
    </Page>
  );
}

function TenantContent({
  tenant,
  resource,
  account,
}: {
  tenant: Tenant;
  resource: Resource<Tenant>;
  account: ReturnType<typeof useAccount>;
}) {
  const isGlobalAdmin = account.administrator;
  const myRole = (account.tenants ?? []).find((t) => t.slug === tenant.slug)?.role;
  const canManageMembers = isGlobalAdmin || myRole === "tenant_admin";
  const tenantResources = useResource(`tenant-resources/${tenant.slug}`, (signal) =>
    fetchTenantResources(tenant.slug, signal),
  );
  const tenantZones = tenantResources.data?.zones ?? [];
  const tenantGroups = tenantResources.data?.groups ?? [];

  return (
    <div className="stack-wide">
      <dl className="facts">
        <div>
          <dt>Name</dt>
          <dd>
            <Data value={tenant.name} />
          </dd>
        </div>
        {raw(tenant.description) !== raw("") && (
          <div>
            <dt>Description</dt>
            <dd>
              <Data value={tenant.description} />
            </dd>
          </div>
        )}
        <div>
          <dt>Zones</dt>
          <dd>
            {String(tenant.zone_count)} / {formatLimit(tenant.quotas.max_zones)}
          </dd>
        </div>
        <div>
          <dt>Record groups</dt>
          <dd>
            {String(tenant.record_group_count)} / {formatLimit(tenant.quotas.max_record_groups)}
          </dd>
        </div>
        <div>
          <dt>Members</dt>
          <dd>{String(tenant.member_count)}</dd>
        </div>
        <div>
          <dt>RRset quota</dt>
          <dd>{formatLimit(tenant.quotas.max_rrsets)}</dd>
        </div>
        <div>
          <dt>Views per zone quota</dt>
          <dd>{formatLimit(tenant.quotas.max_views_per_zone)}</dd>
        </div>
        <div>
          <dt>Zone certificates quota</dt>
          <dd>{formatLimit(tenant.quotas.max_zone_certificates ?? 0)}</dd>
        </div>
        <div>
          <dt>Allowed zone suffixes</dt>
          <dd className="code">
            {tenant.allowed_zone_suffixes.length === 0 ? (
              "Any suffix"
            ) : (
              <DataList values={tenant.allowed_zone_suffixes} />
            )}
          </dd>
        </div>
        <div>
          <dt>Created</dt>
          <dd>
            <Time value={tenant.created_at} />
          </dd>
        </div>
      </dl>

      {canManageMembers && (
        <TenantMembersSection
          tenant={tenant}
          isGlobalAdmin={isGlobalAdmin}
          tenantZones={tenantZones}
          tenantGroups={tenantGroups}
          loadingResources={tenantResources.loading}
          onTenantChanged={resource.reload}
        />
      )}

      <TenantResourcesSection
        tenant={tenant}
        canCreate={canManageMembers}
        zones={tenantZones}
        groups={tenantGroups}
        loading={tenantResources.loading}
      />

      {isGlobalAdmin && (
        <>
          <TenantSettingsSection key={tenant.slug} tenant={tenant} resource={resource} />
          <TenantDangerSection tenant={tenant} resource={resource} />
        </>
      )}
    </div>
  );
}

interface TenantMembersSectionProps {
  tenant: Tenant;
  isGlobalAdmin: boolean;
  tenantZones: readonly Zone[];
  tenantGroups: readonly RecordGroup[];
  loadingResources: boolean;
  onTenantChanged: () => void;
}

function TenantMembersSection({
  tenant,
  isGlobalAdmin,
  tenantZones,
  tenantGroups,
  loadingResources,
  onTenantChanged,
}: TenantMembersSectionProps) {
  const notify = useNotify();
  const pages = usePages(`tenant-members/${tenant.slug}`, (cursor, signal) =>
    api.listTenantMembers(tenant.slug, cursor, signal),
  );
  const [newAccount, setNewAccount] = useState("");
  const [newRole, setNewRole] = useState<TenantRole>("tenant_viewer");
  const [missingAccount, setMissingAccount] = useState(false);
  const [permissionsFor, setPermissionsFor] = useState<TenantMember | null>(null);

  const setRole = useAction(
    async (username: string, role: TenantRole, current: TenantMember | null) => {
      await api.setTenantMember(tenant.slug, username, role, current);
      if (current === null) setNewAccount("");
      notify(
        <>
          <Data value={username} /> is now {role} in tenant <code>{tenant.slug}</code>.
        </>,
      );
      pages.reload();
      onTenantChanged();
    },
  );

  const remove = useAction(async (member: TenantMember) => {
    await api.deleteTenantMember(tenant.slug, member);
    notify(
      <>
        <Data value={member.username} /> removed from tenant <code>{tenant.slug}</code>.
      </>,
    );
    pages.reload();
    onTenantChanged();
  });

  const addError = missingAccount
    ? "Enter an existing account username."
    : setRole.error instanceof ApiError && setRole.error.code === "not_found"
      ? "No existing account with this username was found."
      : undefined;
  const memberConflict = currentTenantMember(setRole.error ?? remove.error);

  return (
    <section aria-labelledby="tenant-members">
      <h2 id="tenant-members">Members</h2>
      {!isGlobalAdmin && (
        <p className="hint">
          Manage roles and granular zone or record group permissions for existing members of this
          tenant. Contact a global administrator to add new accounts to the tenant.
        </p>
      )}
      <PagesView what="tenant members" pages={pages} empty={<p>This tenant has no members yet.</p>}>
        {(members) => (
          <Table label="Tenant members" columns={["Account", "Role", "Actions"]}>
            {members.map((member) => (
              <Row key={keyOf(member.username)}>
                <HeaderCell className="code">
                  {isGlobalAdmin ? (
                    <Link to={`/users/${encodeURIComponent(exact(member.username))}`}>
                      <Data value={member.username} />
                    </Link>
                  ) : (
                    <Data value={member.username} />
                  )}
                </HeaderCell>
                <Cell label="Role">
                  <Badge tone="info">{member.role}</Badge>{" "}
                  <SelectField
                    label={`Role for ${plain(member.username)}`}
                    value={member.role}
                    disabled={setRole.pending || remove.pending}
                    options={tenantRoleOptions}
                    onChange={(value) => {
                      setRole.run(exact(member.username), value as TenantRole, member);
                    }}
                  />
                </Cell>
                <Cell className="cell-actions">
                  <Button
                    small
                    aria-label={`Permissions for ${plain(member.username)}`}
                    onPress={() => {
                      setPermissionsFor(member);
                    }}
                  >
                    Permissions…
                  </Button>
                  <Button
                    small
                    aria-label={`Remove ${plain(member.username)} from ${tenant.slug}`}
                    onPress={() => {
                      remove.run(member);
                    }}
                  >
                    Remove
                  </Button>
                </Cell>
              </Row>
            ))}
          </Table>
        )}
      </PagesView>
      <ChangeError
        title="Could not update member"
        change={setRole.error !== undefined ? setRole : remove}
        known={addError !== undefined}
        advice="Read the member list again before retrying."
        onRead={() => {
          setRole.settle();
          remove.settle();
          pages.reload();
        }}
      >
        {memberConflict !== undefined && (
          <p>
            Current role on the server for <Data value={memberConflict.username} />:{" "}
            <strong>{memberConflict.role}</strong>.
          </p>
        )}
      </ChangeError>
      {isGlobalAdmin && (
        <form
          noValidate
          className="inline-form"
          onSubmit={(e) => {
            e.preventDefault();
            const trimmed = newAccount.trim();
            setMissingAccount(trimmed === "");
            if (trimmed !== "") {
              const existing =
                pages.items?.find((m) => raw(m.username) === raw(trimmed.toLowerCase())) ?? null;
              setRole.run(trimmed, newRole, existing);
            }
          }}
        >
          <TextField
            code
            label="Add existing account"
            placeholder="alice"
            value={newAccount}
            onChange={(value) => {
              setNewAccount(value);
              if (missingAccount) setMissingAccount(false);
            }}
            error={addError}
          />
          <SelectField
            label="Tenant role"
            value={newRole}
            options={tenantRoleOptions}
            onChange={(value) => {
              setNewRole(value as TenantRole);
            }}
          />
          <Button type="submit" isPending={setRole.pending}>
            Add tenant member
          </Button>
        </form>
      )}
      {permissionsFor !== null && (
        <Dialog
          title={
            <>
              Permissions for <Data value={permissionsFor.username} /> in <code>{tenant.slug}</code>
            </>
          }
          onClose={() => {
            setPermissionsFor(null);
          }}
        >
          <div className="stack-wide">
            <ZonePermissionsSection
              username={permissionsFor.username}
              allowedZones={tenantZones}
              loadingZones={loadingResources}
              headingId="member-zone-permissions"
            />
            <GroupPermissionsSection
              username={permissionsFor.username}
              allowedGroups={tenantGroups}
              loadingGroups={loadingResources}
              headingId="member-group-permissions"
            />
            <div className="dialog-actions">
              <Button
                onPress={() => {
                  setPermissionsFor(null);
                }}
              >
                Done
              </Button>
            </div>
          </div>
        </Dialog>
      )}
    </section>
  );
}

function TenantResourcesSection({
  tenant,
  canCreate,
  zones,
  groups,
  loading,
}: {
  tenant: Tenant;
  canCreate: boolean;
  zones: readonly Zone[];
  groups: readonly RecordGroup[];
  loading: boolean;
}) {
  return (
    <section aria-labelledby="tenant-resources" className="stack">
      <div className="toolbar">
        <h2 id="tenant-resources" className="toolbar-text">
          Assigned resources
        </h2>
        {canCreate && (
          <div className="row">
            <Link
              to={`/zones/new?tenant=${encodeURIComponent(tenant.slug)}`}
              className="button button-small"
            >
              New zone in tenant
            </Link>
            <Link
              to={`/zones/new-reverse?tenant=${encodeURIComponent(tenant.slug)}`}
              className="button button-small"
            >
              New reverse zone
            </Link>
            <Link to="/record-groups" className="button button-small">
              Record groups
            </Link>
          </div>
        )}
      </div>
      {loading ? (
        <p className="loading">Loading tenant resources…</p>
      ) : (
        <div className="stack">
          <div>
            <h3>Zones ({String(zones.length)})</h3>
            {zones.length === 0 ? (
              <p className="muted">No zones assigned to this tenant are visible to your account.</p>
            ) : (
              <ul className="resource-links">
                {zones.map((z) => (
                  <li key={keyOf(z.name)}>
                    <Link to={zonePath(z.name)} className="code">
                      <Data value={z.name} />
                    </Link>{" "}
                    <Badge tone="neutral">{z.role}</Badge>
                  </li>
                ))}
              </ul>
            )}
          </div>
          <div>
            <h3>Record groups ({String(groups.length)})</h3>
            {groups.length === 0 ? (
              <p className="muted">
                No record groups assigned to this tenant are visible to your account.
              </p>
            ) : (
              <ul className="resource-links">
                {groups.map((g) => (
                  <li key={keyOf(g.name)}>
                    <Link to={groupPath(g.name)} className="code">
                      <Data value={g.name} />
                    </Link>{" "}
                    {g.role && <Badge tone="neutral">{g.role}</Badge>}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      )}
    </section>
  );
}

interface TenantSettingsValues {
  name: string;
  description: string;
  maxZones: string;
  maxRRsets: string;
  maxGroups: string;
  maxViews: string;
  maxCerts: string;
  suffixes: string;
}

function tenantValuesOf(tenant: Tenant): TenantSettingsValues {
  return {
    name: exact(tenant.name),
    description: exact(tenant.description),
    maxZones: String(tenant.quotas.max_zones),
    maxRRsets: String(tenant.quotas.max_rrsets),
    maxGroups: String(tenant.quotas.max_record_groups),
    maxViews: String(tenant.quotas.max_views_per_zone),
    maxCerts: String(tenant.quotas.max_zone_certificates ?? 0),
    suffixes: tenant.allowed_zone_suffixes.map((s) => exact(s)).join("\n"),
  };
}

const settingsFields = [
  "name",
  "description",
  "maxZones",
  "maxRRsets",
  "maxGroups",
  "maxViews",
  "maxCerts",
  "suffixes",
] as const;

function TenantSettingsSection({
  tenant,
  resource,
}: {
  tenant: Tenant;
  resource: Resource<Tenant>;
}) {
  const notify = useNotify();
  const edits = useEdits(tenantValuesOf(tenant), tenant);
  const { values, set, changes } = edits;
  const changed = Object.keys(changes).length > 0;
  const [localErrors, setLocalErrors] = useState<Record<string, string>>({});
  useUnsaved(changed ? `Settings of tenant ${tenant.slug}` : undefined);

  const take = (next: Tenant, sent: Partial<TenantSettingsValues>) => {
    resource.replace(next);
    edits.settle(sent, tenantValuesOf(next));
  };

  const save = useAction(async (payload: TenantUpdate) => {
    edits.start();
    let next: Tenant;
    try {
      next = await api.updateTenant(tenant, payload);
    } catch (error) {
      const current = currentTenant(error);
      if (current === undefined) {
        if (mayBeDone(error)) resource.drop();
        edits.fail(mayBeDone(error));
        throw error;
      }
      const there = tenantValuesOf(current);
      const done = settingsFields.every((f) => changes[f] === undefined || changes[f] === there[f]);
      take(current, done ? changes : {});
      if (!done) throw error;
      notify(
        <>
          Tenant <Data value={tenant.slug} /> already has these values.
        </>,
      );
      return;
    }
    take(next, changes);
    notify(
      <>
        Tenant <Data value={tenant.slug} /> saved.
      </>,
    );
  });

  const conflict = save.error instanceof ApiError && save.error.code === "version_conflict";

  return (
    <section aria-labelledby="tenant-settings" className="form-narrow">
      <h2 id="tenant-settings">Settings &amp; quotas</h2>
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          if (!changed) {
            save.settle();
            notify("There is nothing to save: no field is different.");
            return;
          }
          const errs: Record<string, string> = {};
          if (values.name.trim() === "") errs.name = "Enter a display name for the tenant.";
          const qZones = parseQuota(values.maxZones, "Max zones");
          const qRRsets = parseQuota(values.maxRRsets, "Max RRsets");
          const qGroups = parseQuota(values.maxGroups, "Max record groups");
          const qViews = parseQuota(values.maxViews, "Max views per zone");
          const qCerts = parseQuota(values.maxCerts, "Max zone certificates");
          if (qZones.error) errs.maxZones = qZones.error;
          if (qRRsets.error) errs.maxRRsets = qRRsets.error;
          if (qGroups.error) errs.maxGroups = qGroups.error;
          if (qViews.error) errs.maxViews = qViews.error;
          if (qCerts.error) errs.maxCerts = qCerts.error;
          setLocalErrors(errs);
          if (Object.keys(errs).length > 0) return;

          save.run({
            name: values.name.trim(),
            description: values.description.trim(),
            quotas: {
              max_zones: qZones.value ?? 0,
              max_rrsets: qRRsets.value ?? 0,
              max_record_groups: qGroups.value ?? 0,
              max_views_per_zone: qViews.value ?? 0,
              max_zone_certificates: qCerts.value ?? 0,
            },
            allowed_zone_suffixes: parseSuffixes(values.suffixes),
          });
        }}
      >
        <TextField
          label="Name"
          value={values.name}
          onChange={(v) => {
            set("name", v);
          }}
          error={localErrors.name ?? fieldError(save.error, "name")}
        />
        <TextField
          label="Description"
          hint="Optional."
          value={values.description}
          onChange={(v) => {
            set("description", v);
          }}
          error={fieldError(save.error, "description")}
        />
        <div className="quota-grid">
          <TextField
            code
            label="Max zones"
            hint="0 = unlimited"
            value={values.maxZones}
            onChange={(v) => {
              set("maxZones", v);
            }}
            error={localErrors.maxZones}
          />
          <TextField
            code
            label="Max RRsets"
            hint="0 = unlimited"
            value={values.maxRRsets}
            onChange={(v) => {
              set("maxRRsets", v);
            }}
            error={localErrors.maxRRsets}
          />
          <TextField
            code
            label="Max record groups"
            hint="0 = unlimited"
            value={values.maxGroups}
            onChange={(v) => {
              set("maxGroups", v);
            }}
            error={localErrors.maxGroups}
          />
          <TextField
            code
            label="Max views per zone"
            hint="0 = unlimited"
            value={values.maxViews}
            onChange={(v) => {
              set("maxViews", v);
            }}
            error={localErrors.maxViews}
          />
          <TextField
            code
            label="Max zone certificates"
            hint="0 = unlimited"
            value={values.maxCerts}
            onChange={(v) => {
              set("maxCerts", v);
            }}
            error={localErrors.maxCerts}
          />
        </div>
        <TextAreaField
          label="Allowed zone suffixes"
          rows={3}
          hint="Optional, one per line. Empty allows any zone name."
          value={values.suffixes}
          onChange={(v) => {
            set("suffixes", v);
          }}
          error={fieldError(save.error, "allowed_zone_suffixes")}
        />
        {conflict ? (
          <Notice tone="warning" alert title="Nothing was saved: somebody changed this tenant">
            <p>
              What you changed is kept, and the rest is now as the server has it. Review and save
              again.
            </p>
          </Notice>
        ) : (
          <ChangeError
            title="Could not save the tenant"
            change={save}
            advice="Read the tenant again before retrying."
            onRead={() => {
              save.settle();
              resource.reload();
            }}
          />
        )}
        <div>
          <Button type="submit" look="primary" isPending={save.pending}>
            Save tenant settings
          </Button>
        </div>
      </form>
    </section>
  );
}

function TenantDangerSection({ tenant, resource }: { tenant: Tenant; resource: Resource<Tenant> }) {
  const [deleting, setDeleting] = useState(false);

  return (
    <section aria-labelledby="tenant-danger">
      <h2 id="tenant-danger">Danger zone</h2>
      <p>
        Deleting a tenant is permanent. All assigned zones and record groups must be reassigned or
        deleted first.
      </p>
      <Button
        look="danger"
        onPress={() => {
          setDeleting(true);
        }}
      >
        Delete tenant…
      </Button>
      {deleting && (
        <DeleteTenantDialog
          tenant={tenant}
          onClose={() => {
            setDeleting(false);
          }}
          onRead={resource.reload}
        />
      )}
    </section>
  );
}

function DeleteTenantDialog({
  tenant,
  onClose,
  onRead,
}: {
  tenant: Tenant;
  onClose: () => void;
  onRead: () => void;
}) {
  const navigate = useNavigate();
  const notify = useNotify();
  const { forget } = useUnsavedRegistry();
  const [typedSlug, setTypedSlug] = useState("");
  const [force, setForce] = useState(false);

  const hasResources = tenant.zone_count > 0 || tenant.record_group_count > 0;
  const del = useAction(async () => {
    await api.deleteTenant(tenant, force);
    forget();
    notify(
      <>
        Tenant <Data value={tenant.slug} /> deleted.
      </>,
    );
    await navigate("/tenants");
  });

  const inUseError = del.error instanceof ApiError && isProblem(del.error.problem, "tenant_in_use");
  const canForce = !hasResources && (tenant.member_count > 0 || inUseError);
  const matches = typedSlug.trim() === tenant.slug;

  return (
    <Dialog title="Delete tenant" onClose={onClose}>
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          if (matches) del.run();
        }}
      >
        {hasResources ? (
          <Notice tone="warning" title="Tenant still has zones or record groups">
            <p>
              This tenant currently owns {String(tenant.zone_count)}{" "}
              {tenant.zone_count === 1 ? "zone" : "zones"} and {String(tenant.record_group_count)}{" "}
              {tenant.record_group_count === 1 ? "record group" : "record groups"}. Reassign or
              delete them before deleting the tenant.
            </p>
          </Notice>
        ) : (
          <p>
            To confirm deletion, type the tenant slug <code>{tenant.slug}</code> below.
          </p>
        )}
        <TextField
          code
          autoFocus
          label="Type the tenant slug to confirm"
          placeholder={tenant.slug}
          value={typedSlug}
          onChange={setTypedSlug}
        />
        {canForce && (
          <Checkbox
            label="Force remove members and delete"
            hint="Removes all tenant memberships before deleting the empty tenant."
            checked={force}
            onChange={setForce}
          />
        )}
        <ChangeError
          title="Could not delete the tenant"
          change={del}
          advice={
            inUseError && !hasResources
              ? "Enable 'Force remove members and delete' above to remove members along with the tenant."
              : "Read the tenant again before retrying."
          }
          onRead={() => {
            del.settle();
            onRead();
          }}
        />
        <div className="dialog-actions">
          <Button onPress={onClose}>Cancel</Button>
          <Button type="submit" look="danger" isDisabled={!matches} isPending={del.pending}>
            Delete tenant
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
