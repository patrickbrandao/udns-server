import { useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { isReverseZoneName } from "../api/algorithms";
import { api, fieldError } from "../api/client";
import type { NewZones, PrimaryEndpointInput, ZoneKind } from "../api/types";
import { contactName } from "../dns/mailbox";
import { nameError } from "../dns/names";
import { useAction } from "../hooks/useAction";
import { usePages } from "../hooks/usePages";
import { adminTenants } from "../layout/access";
import { Page } from "../layout/Page";
import { useAccount } from "../session/context";
import { ChangeError } from "../ui/Async";
import { Button } from "../ui/Button";
import { Data } from "../ui/Data";
import { Checkbox, SelectField, TextField } from "../ui/fields";
import { useNotify } from "../ui/notifications";
import { useUnsaved } from "../ui/unsaved";
import { plain } from "../untrusted";
import { checkAuthority, splitNames } from "./authority";
import { AuthorityFields } from "./AuthorityFields";
import { zonePath } from "./zone/path";

interface PrimaryDraft {
  id: number;
  address: string;
  port: string;
  transport: "tcp" | "dot" | "doq";
}

let nextPrimaryId = 1;
function emptyPrimary(): PrimaryDraft {
  nextPrimaryId += 1;
  return { id: nextPrimaryId, address: "", port: "", transport: "tcp" };
}

/** Splits `host:port` or `[ipv6]:port` when the explicit port field is left empty. */
function splitHostPort(rawAddress: string, rawPort: string): { address: string; port: string } {
  const addr = rawAddress.trim();
  const port = rawPort.trim();
  if (port !== "") return { address: addr, port };
  const bracketed = /^\[([^\]]+)\]:(\d+)$/.exec(addr);
  if (bracketed !== null) return { address: bracketed[1] ?? addr, port: bracketed[2] ?? "" };
  const colonIdx = addr.lastIndexOf(":");
  if (colonIdx > 0 && addr.indexOf(":") === colonIdx) {
    const maybePort = addr.slice(colonIdx + 1);
    if (/^\d+$/.test(maybePort)) return { address: addr.slice(0, colonIdx), port: maybePort };
  }
  return { address: addr, port: "" };
}

const zoneKindOptions = [
  { value: "primary", label: "Primary" },
  { value: "secondary", label: "Secondary" },
  { value: "catalog", label: "Catalog producer" },
  { value: "secondary_catalog", label: "Secondary catalog" },
] as const;

const zonemdOptions = [
  { value: "disabled", label: "Disabled" },
  { value: "warn", label: "Warn (log mismatch, serve zone)" },
  { value: "enforce", label: "Enforce (reject invalid digest)" },
] as const;

const primaryTransportOptions = [
  { value: "tcp", label: "TCP" },
  { value: "dot", label: "DoT (XoT)" },
  { value: "doq", label: "DoQ (XoQ)" },
] as const;

export function NewZonePage() {
  const account = useAccount();
  const navigate = useNavigate();
  const notify = useNotify();
  const [params] = useSearchParams();
  const initialTenantParam = (params.get("tenant") ?? "").trim().toLowerCase();
  const myAdminTenants = adminTenants(account);
  const allTenantsPages = usePages(
    account.administrator ? "tenants-new-zone" : "tenants-new-zone/none",
    (cursor, signal) =>
      account.administrator
        ? api.listTenants(cursor, signal)
        : Promise.resolve({ items: [], next_cursor: null }),
  );
  const tenantOptions = account.administrator
    ? [
        { value: "", label: "None (global zone)" },
        ...(allTenantsPages.items ?? []).map((t) => ({
          value: t.slug,
          label: `${t.slug} — ${plain(t.name)}`,
        })),
      ]
    : myAdminTenants.map((t) => ({
        value: t.slug,
        label: `${t.slug} — ${plain(t.name)}`,
      }));
  const defaultTenant = account.administrator
    ? initialTenantParam
    : myAdminTenants.some((t) => t.slug === initialTenantParam)
      ? initialTenantParam
      : (myAdminTenants[0]?.slug ?? "");

  const [tenantId, setTenantId] = useState(defaultTenant);
  const [name, setName] = useState("");
  const [kind, setKind] = useState<ZoneKind>("primary");
  const [nameservers, setNameservers] = useState("");
  const [contact, setContact] = useState("");
  const [primaries, setPrimaries] = useState<PrimaryDraft[]>(() => [emptyPrimary()]);
  const [zonemdValidation, setZonemdValidation] = useState<"disabled" | "warn" | "enforce">(
    "disabled",
  );
  const zoneCertsEnabled = Boolean(account.policy?.zone_certificates_enabled);
  const defaultAutoCert = Boolean(account.policy?.zone_certificates_default_enabled);
  const [autoCertificate, setAutoCertificate] = useState(defaultAutoCert);
  const [problems, setProblems] = useState<Record<string, string>>({});

  const isSecondary = kind === "secondary" || kind === "secondary_catalog";
  const showAutoCert = zoneCertsEnabled && kind === "primary" && !isReverseZoneName(name.trim());
  const primariesTyped = primaries.some(
    (p) => p.address !== "" || p.port !== "" || p.transport !== "tcp",
  );
  const typed =
    name !== "" ||
    kind !== "primary" ||
    nameservers !== "" ||
    contact !== "" ||
    primariesTyped ||
    zonemdValidation !== "disabled" ||
    (showAutoCert && autoCertificate !== defaultAutoCert);
  const { forget } = useUnsaved(typed ? "The new zone" : undefined);

  const buildPrimaries = (): {
    endpoints: PrimaryEndpointInput[];
    errors: Record<string, string>;
  } => {
    const endpoints: PrimaryEndpointInput[] = [];
    const errors: Record<string, string> = {};
    for (const entry of primaries) {
      const { address, port } = splitHostPort(entry.address, entry.port);
      if (address === "") {
        errors[`primary.${String(entry.id)}.address`] = "Enter a primary IP address or host.";
        continue;
      }
      const endpoint: PrimaryEndpointInput = { address, transport: entry.transport };
      if (port !== "") {
        const parsedPort = Number(port);
        if (!/^\d+$/.test(port) || !Number.isInteger(parsedPort) || parsedPort > 65535) {
          errors[`primary.${String(entry.id)}.port`] = "Port must be from 0 to 65535.";
          continue;
        }
        endpoint.port = parsedPort;
      }
      endpoints.push(endpoint);
    }
    return { endpoints, errors };
  };

  const create = useAction(async () => {
    const zoneName = name.trim();
    let payload: NewZones;
    const tenantField = tenantId !== "" ? { tenant_id: tenantId } : {};
    if (isSecondary) {
      const { endpoints } = buildPrimaries();
      payload = {
        names: [zoneName],
        kind,
        ...tenantField,
        transfer: {
          primaries: endpoints,
          zonemd_validation: zonemdValidation,
        },
      };
    } else {
      payload = {
        names: [zoneName],
        kind,
        ...tenantField,
        nameservers: splitNames(nameservers),
        contact: contactName(contact),
        ...(showAutoCert ? { auto_certificate: autoCertificate } : {}),
      };
    }
    const { items } = await api.createZones(payload);
    notify(
      <>
        Zone <Data value={items[0]?.name ?? zoneName} /> created.
      </>,
    );
    forget();
    await navigate(zonePath(items[0]?.name ?? zoneName));
  });
  const problem = (field: string) => problems[field] ?? fieldError(create.error, field);
  const known = ["names", "kind", "nameservers", "contact", "transfer"].some((f) =>
    fieldError(create.error, f),
  );

  return (
    <Page title="New zone">
      <form
        className="stack form-narrow"
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          const found: Record<string, string> = isSecondary
            ? buildPrimaries().errors
            : checkAuthority(nameservers, contact);
          const badName = nameError(name.trim());
          if (badName !== undefined) found.names = badName;
          setProblems(found);
          create.clear();
          if (Object.keys(found).length === 0) create.run();
        }}
      >
        {(tenantOptions.length > 1 || (!account.administrator && tenantOptions.length > 0)) && (
          <SelectField
            label="Tenant"
            value={tenantId}
            options={tenantOptions}
            onChange={setTenantId}
            error={problem("tenant_id")}
            hint={
              account.administrator
                ? "Optional. Assign this zone to a tenant subject to its quotas and allowed suffixes."
                : "New zones are created inside this tenant and must match its allowed suffixes and quotas."
            }
          />
        )}
        <TextField
          code
          label="Zone name"
          placeholder="example.net"
          required
          value={name}
          onChange={setName}
          error={problem("names")}
          hint={
            <>
              For the names of a block of addresses, use{" "}
              <Link to="/zones/new-reverse">New reverse zone</Link>.
            </>
          }
        />
        <SelectField
          label="Zone kind"
          value={kind}
          options={zoneKindOptions}
          onChange={(value) => {
            setKind(value as ZoneKind);
            setProblems({});
            create.clear();
          }}
          error={problem("kind")}
          hint={
            isSecondary
              ? "Secondary zones receive records from primary servers via AXFR/IXFR and are read-only locally."
              : kind === "catalog"
                ? "Catalog producer zones publish member zone lists (RFC 9432 v2) to secondary consumers."
                : "Authoritative primary zone editable directly in this cluster."
          }
        />
        {isSecondary ? (
          <>
            <fieldset className="record">
              <legend>Primary servers</legend>
              <div className="stack">
                {primaries.map((entry, index) => (
                  <div key={entry.id} className="card stack">
                    <div className="form-grid">
                      <TextField
                        code
                        label={`Primary ${String(index + 1)} address`}
                        placeholder="192.0.2.10"
                        required
                        value={entry.address}
                        onChange={(value) => {
                          setPrimaries((prev) =>
                            prev.map((item) =>
                              item.id === entry.id ? { ...item, address: value } : item,
                            ),
                          );
                        }}
                        error={problems[`primary.${String(entry.id)}.address`]}
                      />
                      <TextField
                        code
                        label={`Primary ${String(index + 1)} port`}
                        placeholder="53"
                        inputMode="numeric"
                        value={entry.port}
                        onChange={(value) => {
                          setPrimaries((prev) =>
                            prev.map((item) =>
                              item.id === entry.id ? { ...item, port: value } : item,
                            ),
                          );
                        }}
                        error={problems[`primary.${String(entry.id)}.port`]}
                      />
                      <SelectField
                        label={`Primary ${String(index + 1)} transport`}
                        value={entry.transport}
                        options={primaryTransportOptions}
                        onChange={(value) => {
                          setPrimaries((prev) =>
                            prev.map((item) =>
                              item.id === entry.id
                                ? { ...item, transport: value as PrimaryDraft["transport"] }
                                : item,
                            ),
                          );
                        }}
                      />
                    </div>
                    {primaries.length > 1 && (
                      <div>
                        <Button
                          small
                          aria-label={`Remove primary ${String(index + 1)}`}
                          onPress={() => {
                            setPrimaries((prev) => prev.filter((item) => item.id !== entry.id));
                          }}
                        >
                          Remove
                        </Button>
                      </div>
                    )}
                  </div>
                ))}
                <div>
                  <Button
                    small
                    onPress={() => {
                      setPrimaries((prev) => [...prev, emptyPrimary()]);
                    }}
                  >
                    Add primary
                  </Button>
                </div>
                <p className="field-hint">
                  To authenticate transfers with TSIG, create the TSIG key in the zone&apos;s TSIG
                  keys tab after creating the zone, then assign it under Transfers.
                </p>
              </div>
            </fieldset>
            <SelectField
              label="ZONEMD validation"
              value={zonemdValidation}
              options={zonemdOptions}
              onChange={(value) => {
                setZonemdValidation(value as "disabled" | "warn" | "enforce");
              }}
              error={problem("transfer")}
              hint="Verify RFC 8976 zone message digests after incoming zone transfers."
            />
          </>
        ) : (
          <>
            <AuthorityFields
              nameservers={nameservers}
              contact={contact}
              onNameservers={setNameservers}
              onContact={setContact}
              problem={problem}
            />
            {showAutoCert && (
              <Checkbox
                label="Enable automatic wildcard certificate (zone + *.zone)"
                hint="Issues and renews a TLS certificate for the zone apex and wildcard via ACME DNS-01 once DNS delegation is ready."
                checked={autoCertificate}
                onChange={setAutoCertificate}
                error={problem("auto_certificate")}
              />
            )}
          </>
        )}
        <ChangeError
          title="Could not create the zone"
          change={create}
          known={known}
          advice="What you typed is kept. Try again: if the zone was already created, the server says that it exists, and changes nothing in it."
          found={
            <>
              If the zone is there, <Link to={zonePath(name.trim())}>open it</Link> to see what it
              has.
            </>
          }
        />
        <div className="row">
          <Button type="submit" look="primary" isPending={create.pending}>
            Create zone
          </Button>
          <Link to="/zones">Cancel</Link>
        </div>
      </form>
    </Page>
  );
}
