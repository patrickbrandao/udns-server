import { useState } from "react";
import { Link, useNavigate } from "react-router";
import { api, fieldError } from "../api/client";
import type { NewTenant, Tenant } from "../api/types";
import { unsureOf, useAction } from "../hooks/useAction";
import { usePages, type Pages } from "../hooks/usePages";
import { Page } from "../layout/Page";
import { useAccount } from "../session/context";
import { ChangeError, PagesView } from "../ui/Async";
import { Button } from "../ui/Button";
import { Data, DataList } from "../ui/Data";
import { Dialog } from "../ui/Dialog";
import { TextAreaField, TextField } from "../ui/fields";
import { useNotify } from "../ui/notifications";
import { OnTheList } from "../ui/OnTheList";
import { Cell, HeaderCell, Row, Table } from "../ui/Table";
import { useUnsaved } from "../ui/unsaved";
import { tenantPath } from "./tenants/path";

function formatLimit(n: number): string {
  return n === 0 ? "∞" : String(n);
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

/** Tenants list and creation (specs/022). */
export function TenantsPage() {
  const { administrator } = useAccount();
  const notify = useNotify();
  const navigate = useNavigate();
  const pages = usePages("tenants", (cursor, signal) => api.listTenants(cursor, signal));
  const [creating, setCreating] = useState(false);

  return (
    <Page title="Tenants">
      <div className="toolbar">
        <p className="toolbar-text">
          {administrator
            ? "Isolated groups of zones, record groups, quotas, and delegated administrators."
            : "Tenants your account belongs to."}
        </p>
        {administrator && (
          <Button
            look="primary"
            onPress={() => {
              setCreating(true);
            }}
          >
            New tenant
          </Button>
        )}
      </div>
      <PagesView
        what="tenants"
        pages={pages}
        empty={
          <p>
            {administrator
              ? "There are no tenants yet. Create one to isolate zones and delegate administration."
              : "Your account does not belong to any tenant."}
          </p>
        }
      >
        {(tenants) => (
          <Table
            label="Tenants"
            columns={["Tenant", "Name", "Usage", "Quotas", "Allowed suffixes"]}
          >
            {tenants.map((tenant) => (
              <Row key={tenant.slug}>
                <HeaderCell className="code">
                  <Link to={tenantPath(tenant.slug)}>{tenant.slug}</Link>
                </HeaderCell>
                <Cell label="Name">
                  <Data value={tenant.name} />
                </Cell>
                <Cell label="Usage">
                  {String(tenant.zone_count)} {tenant.zone_count === 1 ? "zone" : "zones"} ·{" "}
                  {String(tenant.record_group_count)}{" "}
                  {tenant.record_group_count === 1 ? "group" : "groups"} ·{" "}
                  {String(tenant.member_count)} {tenant.member_count === 1 ? "member" : "members"}
                </Cell>
                <Cell label="Quotas">
                  Zones {formatLimit(tenant.quotas.max_zones)} · RRsets{" "}
                  {formatLimit(tenant.quotas.max_rrsets)} · Groups{" "}
                  {formatLimit(tenant.quotas.max_record_groups)} · Views/zone{" "}
                  {formatLimit(tenant.quotas.max_views_per_zone)} · Certs{" "}
                  {formatLimit(tenant.quotas.max_zone_certificates ?? 0)}
                </Cell>
                <Cell label="Allowed suffixes" className="code">
                  {tenant.allowed_zone_suffixes.length === 0 ? (
                    "Any suffix"
                  ) : (
                    <DataList values={tenant.allowed_zone_suffixes} />
                  )}
                </Cell>
              </Row>
            ))}
          </Table>
        )}
      </PagesView>
      {creating && (
        <NewTenantDialog
          pages={pages}
          onClose={() => {
            setCreating(false);
          }}
          onCreated={(tenant) => {
            setCreating(false);
            notify(
              <>
                Tenant <code>{tenant.slug}</code> created.
              </>,
            );
            void navigate(tenantPath(tenant.slug));
          }}
        />
      )}
    </Page>
  );
}

interface NewTenantDialogProps {
  pages: Pages<Tenant>;
  onCreated: (tenant: Tenant) => void;
  onClose: () => void;
}

function NewTenantDialog({ pages, onCreated, onClose }: NewTenantDialogProps) {
  const [slug, setSlug] = useState("");
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [maxZones, setMaxZones] = useState("0");
  const [maxRRsets, setMaxRRsets] = useState("0");
  const [maxGroups, setMaxGroups] = useState("0");
  const [maxViews, setMaxViews] = useState("0");
  const [maxCerts, setMaxCerts] = useState("0");
  const [suffixes, setSuffixes] = useState("");
  const [sentSlug, setSentSlug] = useState("");
  const [localErrors, setLocalErrors] = useState<Record<string, string>>({});

  const dirty =
    slug !== "" ||
    name !== "" ||
    description !== "" ||
    maxZones !== "0" ||
    maxRRsets !== "0" ||
    maxGroups !== "0" ||
    maxViews !== "0" ||
    maxCerts !== "0" ||
    suffixes !== "";
  const { guard, forget } = useUnsaved(dirty ? "The new tenant" : undefined);
  const close = () => {
    guard(onClose);
  };

  const create = useAction(async (input: NewTenant) => {
    setSentSlug(input.slug);
    const created = await unsureOf(api.createTenant(input), pages.reload);
    forget();
    onCreated(created);
  });

  const problem = (field: string) => localErrors[field] ?? fieldError(create.error, field);
  const known = ["slug", "name", "description", "quotas", "allowed_zone_suffixes"].some(
    (f) => problem(f) !== undefined,
  );

  return (
    <Dialog title="New tenant" onClose={close}>
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          const errs: Record<string, string> = {};
          const cleanSlug = slug.trim().toLowerCase();
          if (!/^[a-z0-9][a-z0-9_-]{0,62}$/.test(cleanSlug)) {
            errs.slug =
              "Start with a lowercase letter or digit and use only lowercase letters, digits, hyphens, and underscores (1 to 63 characters).";
          }
          if (name.trim() === "") {
            errs.name = "Enter a display name for the tenant.";
          }
          const qZones = parseQuota(maxZones, "Max zones");
          const qRRsets = parseQuota(maxRRsets, "Max RRsets");
          const qGroups = parseQuota(maxGroups, "Max record groups");
          const qViews = parseQuota(maxViews, "Max views per zone");
          const qCerts = parseQuota(maxCerts, "Max zone certificates");
          if (qZones.error) errs.max_zones = qZones.error;
          if (qRRsets.error) errs.max_rrsets = qRRsets.error;
          if (qGroups.error) errs.max_record_groups = qGroups.error;
          if (qViews.error) errs.max_views_per_zone = qViews.error;
          if (qCerts.error) errs.max_zone_certificates = qCerts.error;
          setLocalErrors(errs);
          if (Object.keys(errs).length > 0) return;

          const input: NewTenant = {
            slug: cleanSlug,
            name: name.trim(),
            description: description.trim(),
            quotas: {
              max_zones: qZones.value ?? 0,
              max_rrsets: qRRsets.value ?? 0,
              max_record_groups: qGroups.value ?? 0,
              max_views_per_zone: qViews.value ?? 0,
              max_zone_certificates: qCerts.value ?? 0,
            },
            allowed_zone_suffixes: parseSuffixes(suffixes),
          };
          create.run(input);
        }}
      >
        <TextField
          code
          autoFocus
          label="Slug"
          placeholder="acme"
          hint="Stable identifier in lowercase letters, digits, hyphens, and underscores (1 to 63 characters)."
          value={slug}
          onChange={(v) => {
            setSlug(v);
            if (localErrors.slug) setLocalErrors((prev) => ({ ...prev, slug: "" }));
          }}
          error={problem("slug")}
        />
        <TextField
          label="Name"
          placeholder="Acme Corp"
          value={name}
          onChange={(v) => {
            setName(v);
            if (localErrors.name) setLocalErrors((prev) => ({ ...prev, name: "" }));
          }}
          error={problem("name")}
        />
        <TextField
          label="Description"
          hint="Optional."
          value={description}
          onChange={setDescription}
          error={problem("description")}
        />
        <div className="quota-grid">
          <TextField
            code
            label="Max zones"
            hint="0 = unlimited"
            value={maxZones}
            onChange={setMaxZones}
            error={localErrors.max_zones}
          />
          <TextField
            code
            label="Max RRsets"
            hint="0 = unlimited"
            value={maxRRsets}
            onChange={setMaxRRsets}
            error={localErrors.max_rrsets}
          />
          <TextField
            code
            label="Max record groups"
            hint="0 = unlimited"
            value={maxGroups}
            onChange={setMaxGroups}
            error={localErrors.max_record_groups}
          />
          <TextField
            code
            label="Max views per zone"
            hint="0 = unlimited"
            value={maxViews}
            onChange={setMaxViews}
            error={localErrors.max_views_per_zone}
          />
          <TextField
            code
            label="Max zone certificates"
            hint="0 = unlimited"
            value={maxCerts}
            onChange={setMaxCerts}
            error={localErrors.max_zone_certificates}
          />
        </div>
        <TextAreaField
          label="Allowed zone suffixes"
          placeholder="customer.example.net"
          rows={2}
          hint="Optional, one per line. Empty allows any zone name."
          value={suffixes}
          onChange={setSuffixes}
          error={problem("allowed_zone_suffixes")}
        />
        <ChangeError
          title="Could not create the tenant"
          change={create}
          known={known}
          advice={<OnTheList what="tenant" name={sentSlug} pages={pages} />}
          onRead={pages.reload}
        />
        <div className="dialog-actions">
          <Button onPress={close}>Cancel</Button>
          <Button type="submit" look="primary" isPending={create.pending}>
            Create tenant
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
