import { Fragment, useState } from "react";
import { Link } from "react-router";
import { api, ApiError, fieldError } from "../api/client";
import type {
  CapabilityName,
  CreatedToken,
  NewToken,
  Role,
  Token,
  TokenZoneViewsInput,
} from "../api/types";
import { unsureOf, useAction } from "../hooks/useAction";
import { usePages, type Pages } from "../hooks/usePages";
import { isTenantAdmin } from "../layout/access";
import { Page } from "../layout/Page";
import { useAccount } from "../session/context";
import { ChangeError, PagesView } from "../ui/Async";
import { Badge } from "../ui/Badge";
import { Button } from "../ui/Button";
import { ConfirmDialog } from "../ui/ConfirmDialog";
import { Data, DataList } from "../ui/Data";
import { Dialog } from "../ui/Dialog";
import { endOfDay, expiryError, expiryHint } from "../ui/expiry";
import { Checkbox, Radios, SelectField, TextAreaField, TextField } from "../ui/fields";
import { Notice } from "../ui/Notice";
import { useNotify } from "../ui/notifications";
import { OnTheList } from "../ui/OnTheList";
import { SecretDialog } from "../ui/SecretDialog";
import { Cell, HeaderCell, Row, Table } from "../ui/Table";
import { Time } from "../ui/Timestamp";
import { useUnsaved } from "../ui/unsaved";
import { joined, plain, type Untrusted } from "../untrusted";
import { ALL_CAPABILITIES } from "./PermissionsMatrix";
import { parseRuleDrafts, RecordRulesEditor, type RuleDraft } from "./RecordRulesEditor";
import { tenantPath } from "./tenants/path";
import { AcmeFields, Reach } from "./zone/TsigKeysPage";

/** The account in use: its data, password, tenants, and API tokens. */
export function AccountPage() {
  const account = useAccount();
  const notify = useNotify();
  const pages = usePages("tokens", (cursor, signal) => api.tokens(cursor, signal));
  const [creating, setCreating] = useState(false);
  const [created, setCreated] = useState<CreatedToken>();
  const [deleting, setDeleting] = useState<Token>();
  const tenants = account.tenants ?? [];

  return (
    <Page title="Your account">
      <dl className="facts">
        <div>
          <dt>User name</dt>
          <dd>
            <Data value={account.username} />
          </dd>
        </div>
        <div>
          <dt>Email</dt>
          <dd>{account.email === null ? "None" : <Data value={account.email} />}</dd>
        </div>
        <div>
          <dt>Role</dt>
          <dd>{account.administrator ? "administrator" : "by zone"}</dd>
        </div>
        {tenants.length > 0 && (
          <div>
            <dt>Tenants</dt>
            <dd>
              {tenants.map((t, idx) => (
                <Fragment key={t.slug}>
                  {idx > 0 && ", "}
                  <Link to={tenantPath(t.slug)} className="code">
                    {t.slug}
                  </Link>{" "}
                  ({t.role})
                </Fragment>
              ))}
            </dd>
          </div>
        )}
        <div>
          <dt>Password</dt>
          <dd>
            <Link to="/password" state={{ from: "/account" }}>
              Change password
            </Link>
          </dd>
        </div>
      </dl>
      <section aria-labelledby="tokens">
        <div className="toolbar">
          <div className="toolbar-text">
            <h2 id="tokens">API tokens</h2>
            <p>For programs that act in your name. They never do more than your account can.</p>
          </div>
          <Button
            look="primary"
            onPress={() => {
              setCreating(true);
            }}
          >
            New token
          </Button>
        </div>
        <PagesView what="tokens" pages={pages} empty={<p>You have no API tokens.</p>}>
          {(tokens) => (
            <Table
              label="API tokens"
              columns={["Name", "Role", "Zones", "Can change", "Last used", "Expires", "Actions"]}
            >
              {tokens.map((token) => (
                <Row key={token.id}>
                  <HeaderCell className="code">
                    <Data value={token.name} />
                  </HeaderCell>
                  <Cell label="Role">{token.role}</Cell>
                  <Cell label="Zones" className="code">
                    <div>
                      {token.zones === null ? (
                        "All of yours"
                      ) : token.zones.length === 0 ? (
                        "None"
                      ) : (
                        <DataList values={token.zones} />
                      )}
                    </div>
                    {token.views != null && token.views.length > 0 && (
                      <div className="muted">
                        Views:{" "}
                        {token.views.map((tv, idx) => (
                          <Fragment key={idx}>
                            {idx > 0 && "; "}
                            <Data value={tv.zone} /> (<DataList values={tv.views} />)
                          </Fragment>
                        ))}
                      </div>
                    )}
                  </Cell>
                  <Cell label="Can change">
                    <Reach
                      acmeOnly={token.acme_only}
                      acmeName={token.acme_name}
                      rules={token.rules}
                      readOnly={token.role === "viewer"}
                    />
                    {token.all_record_groups === true && (
                      <div className="muted">Record groups: all accessible</div>
                    )}
                    {token.all_record_groups !== true &&
                      token.record_groups != null &&
                      token.record_groups.length > 0 && (
                        <div className="muted">
                          Record groups: <DataList values={token.record_groups} />
                        </div>
                      )}
                    {token.capabilities != null && token.capabilities.length > 0 && (
                      <div className="muted">Capabilities: {token.capabilities.join(", ")}</div>
                    )}
                    {(token.manage_keys ||
                      token.export_private_keys ||
                      token.download_zone_certificates === true) && (
                      <div className="row row-note">
                        {token.manage_keys && <Badge tone="info">Manage keys</Badge>}
                        {token.export_private_keys && (
                          <Badge tone="warning">Export private keys</Badge>
                        )}
                        {token.download_zone_certificates === true && (
                          <Badge tone="info">Download zone certificates</Badge>
                        )}
                      </div>
                    )}
                    {token.certificates != null && token.certificates.length > 0 && (
                      <div className="muted">
                        Certificates: <code>{token.certificates.join(", ")}</code>
                      </div>
                    )}
                  </Cell>
                  <Cell label="Last used">
                    {token.last_used_at === null ? (
                      "Not since this server started"
                    ) : (
                      <Time value={token.last_used_at} />
                    )}
                  </Cell>
                  <Cell label="Expires">
                    {token.expires_at === null ? (
                      <Badge tone="neutral">Never</Badge>
                    ) : (
                      <Time value={token.expires_at} />
                    )}
                  </Cell>
                  <Cell className="cell-actions">
                    <Button
                      small
                      aria-label={`Revoke ${plain(token.name)}`}
                      onPress={() => {
                        setDeleting(token);
                      }}
                    >
                      Revoke
                    </Button>
                  </Cell>
                </Row>
              ))}
            </Table>
          )}
        </PagesView>
      </section>
      {creating && (
        <NewTokenDialog
          onClose={() => {
            setCreating(false);
          }}
          pages={pages}
          onCreated={(token) => {
            setCreating(false);
            setCreated(token);
            pages.reload();
          }}
        />
      )}
      {created && (
        <SecretDialog
          title={
            <>
              Token <Data value={created.token.name} /> created
            </>
          }
          what="token"
          value={created.secret}
          onClose={() => {
            setCreated(undefined);
          }}
        />
      )}
      {deleting && (
        <ConfirmDialog
          title="Revoke token"
          action="Revoke token"
          failure="Could not revoke the token"
          onClose={() => {
            setDeleting(undefined);
          }}
          onRead={pages.reload}
          onConfirm={async () => {
            await api.deleteToken(deleting);
            setDeleting(undefined);
            notify(
              <>
                Token <Data value={deleting.name} /> revoked.
              </>,
            );
            pages.reload();
          }}
        >
          <p>
            Programs that use{" "}
            <code>
              <Data value={deleting.name} />
            </code>{" "}
            lose access at once.
          </p>
        </ConfirmDialog>
      )}
    </Page>
  );
}

const roles: Record<Role, string> = {
  viewer: "Viewer: only reads",
  editor: "Editor: changes records",
  zone_admin: "Zone administrator: manages zone settings",
  administrator: "Administrator: everything",
};

interface ViewScopeDraft {
  zone: string;
  views: string;
}

interface NewTokenDialogProps {
  onCreated: (token: CreatedToken) => void;
  onClose: () => void;
  /** The list where it will be. */
  pages: Pages<Token>;
}

function NewTokenDialog({ onCreated, onClose, pages }: NewTokenDialogProps) {
  const account = useAccount();
  const { administrator } = account;
  // What the account may do in its zones and record groups.
  const own = usePages("own-zones", (cursor, signal) => api.zones("", cursor, signal));
  const ownGroups = usePages(
    !administrator && (account.accessible_group_count ?? 0) > 0 ? "own-groups" : "own-groups/none",
    (cursor, signal) =>
      !administrator && (account.accessible_group_count ?? 0) > 0
        ? api.listRecordGroups("", cursor, signal)
        : Promise.resolve({ items: [], next_cursor: null }),
  );
  const hasZoneAdmin =
    isTenantAdmin(account) || (own.items ?? []).some((z) => z.role === "zone_admin");
  const edits =
    administrator ||
    hasZoneAdmin ||
    own.hasMore ||
    (own.items ?? []).some((z) => z.role === "editor") ||
    ownGroups.hasMore ||
    (ownGroups.items ?? []).some((g) => g.role === "editor" || g.role === "group_admin");
  const allowed: Role[] = administrator
    ? ["viewer", "editor", "zone_admin", "administrator"]
    : hasZoneAdmin
      ? ["viewer", "editor", "zone_admin"]
      : edits
        ? ["viewer", "editor"]
        : ["viewer"];

  const [name, setName] = useState("");
  const [sent, setSent] = useState<{ name: string; zones: string[] }>({ name: "", zones: [] });
  const [role, setRole] = useState<Role>("viewer");
  const [scope, setScope] = useState("some");
  const [zones, setZones] = useState("");
  const [acmeOnly, setAcmeOnly] = useState(false);
  const [acmeName, setAcmeName] = useState("");
  const [viewRows, setViewRows] = useState<ViewScopeDraft[]>([]);
  const [groupScope, setGroupScope] = useState("default");
  const [recordGroupsText, setRecordGroupsText] = useState("");
  const [selectedCaps, setSelectedCaps] = useState<CapabilityName[]>([]);
  const [ruleDrafts, setRuleDrafts] = useState<RuleDraft[]>([]);
  const [manageKeys, setManageKeys] = useState(false);
  const [exportPrivateKeys, setExportPrivateKeys] = useState(false);
  const [downloadZoneCerts, setDownloadZoneCerts] = useState(false);
  const [certificatesText, setCertificatesText] = useState("");
  const [expires, setExpires] = useState("");
  const [noZones, setNoZones] = useState(false);
  const [localError, setLocalError] = useState<string>();
  const [badExpiry, setBadExpiry] = useState<string>();

  const acmeActive = role === "editor" && acmeOnly;
  const hasExplicitViews =
    !acmeActive &&
    scope !== "none" &&
    viewRows.some((r) => r.zone.trim() !== "" || r.views.trim() !== "");
  const hasRules =
    !acmeActive &&
    scope !== "none" &&
    ruleDrafts.some((r) => r.pattern.trim() !== "" || r.types.trim() !== "");
  const keysBlocked =
    role === "viewer" || scope === "none" || acmeActive || hasExplicitViews || hasRules;

  const certDownloadBlocked = scope === "none" || acmeActive;

  const typed =
    [name, zones, acmeName, recordGroupsText, certificatesText, expires].some(
      (text) => text !== "",
    ) ||
    viewRows.length > 0 ||
    ruleDrafts.length > 0;
  const chosen =
    role !== "viewer" ||
    scope !== "some" ||
    acmeOnly ||
    groupScope !== "default" ||
    selectedCaps.length > 0 ||
    manageKeys ||
    exportPrivateKeys ||
    downloadZoneCerts;
  const { guard } = useUnsaved(typed || chosen ? "The new token" : undefined);
  const close = () => {
    guard(onClose);
  };
  const list = zones.split(/[\s,]+/).filter((z) => z !== "");
  const groupList = recordGroupsText.split(/[\s,]+/).filter((g) => g !== "");
  const certList = certificatesText
    .split(/[\s,]+/)
    .map((c) => c.trim().toLowerCase())
    .filter((c) => c !== "");

  const toggleCap = (cap: CapabilityName, checked: boolean) => {
    setSelectedCaps((prev) =>
      checked ? [...new Set([...prev, cap])] : prev.filter((c) => c !== cap),
    );
  };
  const clearKeyScopes = () => {
    setManageKeys(false);
    setExportPrivateKeys(false);
  };

  const create = useAction(async (token: NewToken) => {
    setSent({ name: name.trim(), zones: list });
    onCreated(await unsureOf(api.createToken(token), pages.reload));
  });
  const problem = (field: string) => fieldError(create.error, field);
  const known = [
    "name",
    "role",
    "zones",
    "views",
    "record_groups",
    "capabilities",
    "rules",
    "acme_name",
    "manage_keys",
    "export_private_keys",
    "download_zone_certificates",
    "certificates",
    "expires_at",
  ].some((f) => problem(f) !== undefined);

  return (
    <Dialog title="New API token" onClose={close}>
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          const dateProblem = expiryError(expires);
          setBadExpiry(dateProblem);
          setLocalError(undefined);

          const hasGroups = groupScope === "all" || (groupScope === "some" && groupList.length > 0);
          const missingZones = scope === "some" && list.length === 0 && !hasGroups;
          setNoZones(missingZones);
          if (missingZones || dateProblem !== undefined) return;

          if (scope === "none" && !hasGroups) {
            setLocalError(
              "Select All accessible record groups or Specific record groups when no zones are selected.",
            );
            return;
          }
          if (groupScope === "some" && groupList.length === 0) {
            setLocalError("Enter at least one record group name.");
            return;
          }

          const parsedViews: TokenZoneViewsInput[] = [];
          if (!acmeActive && scope !== "none") {
            for (let i = 0; i < viewRows.length; i++) {
              const row = viewRows[i];
              if (!row) continue;
              const z = row.zone.trim().toLowerCase();
              const vs = row.views
                .split(/[\s,]+/)
                .map((v) => v.trim().toLowerCase())
                .filter((v) => v !== "");
              if (z === "" && vs.length === 0) continue;
              if (z === "" || vs.length === 0) {
                setLocalError(
                  `View restriction ${String(i + 1)}: enter both a zone name and at least one view (such as @default).`,
                );
                return;
              }
              parsedViews.push({ zone: z, views: [...new Set(vs)] });
            }
          }

          const parsedRules =
            !acmeActive && scope !== "none" ? parseRuleDrafts(ruleDrafts) : { rules: [] };
          if (parsedRules.error !== undefined) {
            setLocalError(parsedRules.error);
            return;
          }

          const effectiveCaps =
            acmeActive || role === "viewer"
              ? []
              : parsedViews.length > 0
                ? selectedCaps.filter((c) => c === "manage_groups_binding")
                : selectedCaps;

          const below = acmeName.trim();
          const token: NewToken = {
            name: name.trim(),
            role,
            zones: scope === "all" ? null : scope === "none" ? [] : list,
            acme_only: acmeActive,
            acme_name: acmeActive && below !== "" ? below : null,
            expires_at: endOfDay(expires),
            ...(parsedViews.length > 0 ? { views: parsedViews } : {}),
            ...(!acmeActive && groupScope === "all" ? { all_record_groups: true } : {}),
            ...(!acmeActive && groupScope === "some" ? { record_groups: groupList } : {}),
            ...(effectiveCaps.length > 0 ? { capabilities: effectiveCaps } : {}),
            ...(parsedRules.rules.length > 0 ? { rules: parsedRules.rules } : {}),
            ...(!keysBlocked && manageKeys ? { manage_keys: true } : {}),
            ...(!keysBlocked && exportPrivateKeys ? { export_private_keys: true } : {}),
            ...(!certDownloadBlocked && downloadZoneCerts
              ? { download_zone_certificates: true }
              : {}),
            ...(!certDownloadBlocked &&
            !(!keysBlocked && (manageKeys || exportPrivateKeys)) &&
            certList.length > 0
              ? { certificates: certList }
              : {}),
          };
          create.run(token);
        }}
      >
        <TextField
          code
          autoFocus
          label="Name"
          hint="Say what uses it, to recognize it later."
          value={name}
          onChange={setName}
          error={problem("name")}
        />
        <SelectField
          label="Role"
          value={role}
          options={allowed.map((r) => ({ value: r, label: roles[r] }))}
          onChange={(value) => {
            const nextRole = value as Role;
            setRole(nextRole);
            if (nextRole === "viewer" || (nextRole === "editor" && acmeOnly)) {
              clearKeyScopes();
            }
          }}
          error={problem("role")}
        />
        <Radios
          legend="Zones"
          value={scope}
          options={[
            { value: "some", label: "Only these" },
            { value: "all", label: "All of yours", hint: "Also the ones you receive later." },
            {
              value: "none",
              label: "None (record groups only)",
              hint: "Restrict this token strictly to record groups.",
            },
          ]}
          onChange={(value) => {
            setScope(value);
            if (value === "none") {
              clearKeyScopes();
              if (groupScope === "default") setGroupScope("some");
            }
          }}
        />
        {scope === "some" && (
          <TextAreaField
            label="Zone names"
            placeholder="example.net"
            rows={2}
            hint="One per line."
            value={zones}
            onChange={setZones}
            error={noZones ? "Enter at least one zone." : zonesProblem(create.error, sent.zones)}
          />
        )}
        {role === "editor" && scope !== "none" && (
          <AcmeFields
            acmeOnly={acmeOnly}
            acmeName={acmeName}
            onAcmeOnly={(checked) => {
              setAcmeOnly(checked);
              if (checked) clearKeyScopes();
            }}
            onAcmeName={setAcmeName}
            error={problem("acme_name")}
          />
        )}
        {!acmeActive && scope !== "none" && (
          <fieldset className="rules-editor">
            <legend>View restrictions (optional)</legend>
            <p className="hint">
              Limit specific zones to chosen views (use <code>@default</code> for the default view).
            </p>
            {viewRows.map((row, index) => (
              <div key={index} className="rule-row">
                <TextField
                  code
                  label={`Zone for views ${String(index + 1)}`}
                  placeholder="example.net"
                  value={row.zone}
                  onChange={(value) => {
                    if (value.trim() !== "") clearKeyScopes();
                    setViewRows((prev) =>
                      prev.map((r, i) => (i === index ? { ...r, zone: value } : r)),
                    );
                  }}
                />
                <TextField
                  code
                  label={`Allowed views ${String(index + 1)}`}
                  placeholder="@default, corp-internal"
                  value={row.views}
                  onChange={(value) => {
                    if (value.trim() !== "") clearKeyScopes();
                    setViewRows((prev) =>
                      prev.map((r, i) => (i === index ? { ...r, views: value } : r)),
                    );
                  }}
                />
                <Button
                  small
                  aria-label={`Remove view restriction ${String(index + 1)}`}
                  onPress={() => {
                    setViewRows((prev) => prev.filter((_, i) => i !== index));
                  }}
                >
                  Remove
                </Button>
              </div>
            ))}
            {problem("views") !== undefined && (
              <p className="field-error" role="alert">
                <Data value={problem("views") ?? ""} />
              </p>
            )}
            <div>
              <Button
                small
                onPress={() => {
                  setViewRows((prev) => [...prev, { zone: "", views: "" }]);
                  // Uncheck whole-zone capabilities incompatible with explicit views.
                  setSelectedCaps((prev) => prev.filter((c) => c === "manage_groups_binding"));
                }}
              >
                Add view restriction
              </Button>
            </div>
          </fieldset>
        )}
        {!acmeActive && (
          <Radios
            legend="Record groups"
            value={groupScope}
            options={[
              {
                value: "default",
                label: "None",
                hint: "Token does not access record groups directly.",
              },
              {
                value: "all",
                label: "All accessible record groups",
                hint: "Every record group your account can access.",
              },
              {
                value: "some",
                label: "Specific record groups",
                hint: "List exact record group names below.",
              },
            ]}
            onChange={setGroupScope}
          />
        )}
        {!acmeActive && groupScope === "some" && (
          <TextAreaField
            label="Record group names"
            placeholder="std-site-01"
            rows={2}
            hint="One per line."
            value={recordGroupsText}
            onChange={setRecordGroupsText}
            error={problem("record_groups")}
          />
        )}
        {!acmeActive && role !== "viewer" && (
          <fieldset className="caps-grid">
            <legend>Capabilities (optional)</legend>
            <p className="hint">
              {hasExplicitViews
                ? "Explicit view restrictions allow only Bind record groups; whole-zone capabilities are disabled."
                : "Leave unchecked to inherit your role defaults, or pick an explicit subset."}
            </p>
            <div className="caps-list">
              {ALL_CAPABILITIES.map((cap) => {
                const blocked = hasExplicitViews && cap.key !== "manage_groups_binding";
                return (
                  <Checkbox
                    key={cap.key}
                    label={cap.label}
                    hint={cap.hint}
                    disabled={blocked}
                    checked={!blocked && selectedCaps.includes(cap.key)}
                    onChange={(checked) => {
                      toggleCap(cap.key, checked);
                    }}
                  />
                );
              })}
            </div>
            {problem("capabilities") !== undefined && (
              <p className="field-error" role="alert">
                <Data value={problem("capabilities") ?? ""} />
              </p>
            )}
          </fieldset>
        )}
        {!acmeActive && scope !== "none" && (
          <RecordRulesEditor
            drafts={ruleDrafts}
            onChange={(next) => {
              setRuleDrafts(next);
              if (next.some((r) => r.pattern.trim() !== "" || r.types.trim() !== "")) {
                clearKeyScopes();
              }
            }}
            legend="Record rules (optional)"
            error={problem("rules")}
          />
        )}
        <fieldset className="caps-grid">
          <legend>Private key access (opt-in)</legend>
          <Notice tone="warning" title="Sensitive key scopes are disabled by default">
            <p>
              Only grant these opt-in permissions to trusted automation or MCP clients (D-0071).
              Private key export allows reading raw DNSSEC, TSIG, and server TLS private keys.
            </p>
          </Notice>
          {keysBlocked && (
            <p className="hint">
              Unavailable for viewer or record-group-only tokens, or while ACME-only mode, explicit
              view restrictions, or record rules are active.
            </p>
          )}
          <div className="stack-tight">
            <Checkbox
              label="Manage private keys (manage_keys)"
              hint="Allows creating, importing, updating, rotating, and deleting keys within this token's zones and role."
              disabled={keysBlocked}
              checked={!keysBlocked && manageKeys}
              onChange={setManageKeys}
              error={problem("manage_keys")}
            />
            <Checkbox
              label="Export private keys (export_private_keys)"
              hint="Allows exporting raw private key material via API and MCP (when mcp.key_management is full). Disabled even for administrator tokens unless checked."
              disabled={keysBlocked}
              checked={!keysBlocked && exportPrivateKeys}
              onChange={setExportPrivateKeys}
              error={problem("export_private_keys")}
            />
            <Checkbox
              label="Download zone certificates (download_zone_certificates)"
              hint="Allows downloading TLS certificate private keys and bundles for the selected zones (can be combined with Viewer role for Nginx/HAProxy/Caddy automation)."
              disabled={certDownloadBlocked}
              checked={!certDownloadBlocked && downloadZoneCerts}
              onChange={setDownloadZoneCerts}
              error={problem("download_zone_certificates")}
            />
            {!certDownloadBlocked && (
              <TextField
                code
                label="Allowed certificates (optional)"
                placeholder="default, mail.example.net"
                hint={
                  !keysBlocked && (manageKeys || exportPrivateKeys)
                    ? "Unavailable while manage_keys or export_private_keys is enabled."
                    : "Optional comma-separated certificate IDs or FQDNs. Leave empty to allow all certificates in the token's zones."
                }
                disabled={!keysBlocked && (manageKeys || exportPrivateKeys)}
                value={!keysBlocked && (manageKeys || exportPrivateKeys) ? "" : certificatesText}
                onChange={setCertificatesText}
                error={problem("certificates")}
              />
            )}
          </div>
        </fieldset>
        <TextField
          label="Expires"
          type="date"
          max="9999-12-31"
          hint={expiryHint}
          value={expires}
          onChange={(value) => {
            setExpires(value);
            if (badExpiry !== undefined) setBadExpiry(undefined);
          }}
          error={badExpiry ?? problem("expires_at")}
        />
        {localError !== undefined && (
          <p className="field-error" role="alert">
            {localError}
          </p>
        )}
        <ChangeError
          title="Could not create the token"
          change={create}
          known={known}
          advice={<OnTheList what="token" name={sent.name} pages={pages} />}
          onRead={pages.reload}
        />
        <div className="dialog-actions">
          <Button onPress={close}>Cancel</Button>
          <Button type="submit" look="primary" isPending={create.pending}>
            Create token
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

/** What is wrong in the list of zones, with the name of the zone that it is about. */
function zonesProblem(error: unknown, sent: string[]): Untrusted | undefined {
  if (!(error instanceof ApiError)) return undefined;
  const found = error.problem.errors?.find((e) => e.field === "zones");
  const name = sent[found?.index ?? -1];
  return found && name !== undefined ? joined`${name}: ${found.detail}` : found?.detail;
}
