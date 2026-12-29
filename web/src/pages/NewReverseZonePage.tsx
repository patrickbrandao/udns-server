import { useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { api, ApiError, fieldError } from "../api/client";
import { isClassless, parseBlock, reverseZones } from "../dns/ip";
import { contactName } from "../dns/mailbox";
import { useAction } from "../hooks/useAction";
import { usePages } from "../hooks/usePages";
import { adminTenants } from "../layout/access";
import { Page } from "../layout/Page";
import { useAccount } from "../session/context";
import { ChangeError } from "../ui/Async";
import { Button } from "../ui/Button";
import { Notice } from "../ui/Notice";
import { SelectField, TextField } from "../ui/fields";
import { useNotify } from "../ui/notifications";
import { useUnsaved } from "../ui/unsaved";
import { plain } from "../untrusted";
import { checkAuthority, splitNames } from "./authority";
import { AuthorityFields } from "./AuthorityFields";
import { zonePath } from "./zone/path";

/** The names that the server says that exist: it then creates none of the ones that were sent. */
function existingIn(error: unknown, sent: string[]): string[] {
  if (!(error instanceof ApiError) || error.code !== "zone_exists") return [];
  return (error.problem.errors ?? []).flatMap((e) => sent[e.index ?? -1] ?? []);
}

/** Creates the reverse zones that cover a block of addresses. */
export function NewReverseZonePage() {
  const account = useAccount();
  const navigate = useNavigate();
  const notify = useNotify();
  const [params] = useSearchParams();
  const initialTenantParam = (params.get("tenant") ?? "").trim().toLowerCase();
  const myAdminTenants = adminTenants(account);
  const allTenantsPages = usePages(
    account.administrator ? "tenants-new-reverse" : "tenants-new-reverse/none",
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
  const [text, setText] = useState("");
  const [nameservers, setNameservers] = useState("");
  const [contact, setContact] = useState("");
  const [problems, setProblems] = useState<Record<string, string>>({});
  const typed = text !== "" || nameservers !== "" || contact !== "";
  const { forget } = useUnsaved(typed ? "The new reverse zone" : undefined);
  /** The ones of the block that the server already had. */
  const [existing, setExisting] = useState<readonly string[]>([]);

  const block = text.trim() === "" ? undefined : parseBlock(text);
  const valid = typeof block === "object" ? block : undefined;
  const zones = valid ? reverseZones(valid) : [];

  const missing = zones.filter((z) => !existing.includes(z));
  const wanted = missing.length === 0 ? zones : missing;

  /** `unsure`: an attempt before this one had no answer. */
  const create = useAction(async (unsure: boolean) => {
    try {
      await api.createZones({
        names: wanted,
        ...(tenantId !== "" ? { tenant_id: tenantId } : {}),
        nameservers: splitNames(nameservers),
        contact: contactName(contact),
      });
      notify(
        wanted.length === 1 ? "Reverse zone created." : `${String(wanted.length)} zones created.`,
      );
    } catch (error) {
      const found = existingIn(error, wanted);
      setExisting([...existing, ...found]);
      // They are created together: if all of them exist, it was the attempt that had no answer.
      if (!unsure || found.length < wanted.length) throw error;
      notify(
        wanted.length === 1
          ? "The reverse zone was already there."
          : `The ${String(wanted.length)} zones were already there.`,
      );
    }
    forget();
    const [only] = zones;
    await navigate(
      zones.length === 1 && only !== undefined ? zonePath(only) : "/zones?search=.arpa",
    );
  });
  const problem = (field: string) => problems[field] ?? fieldError(create.error, field);
  const nameProblem = existing.length === 0 ? problem("names") : undefined;

  return (
    <Page title="New reverse zone">
      <form
        className="stack form-narrow"
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          const found = checkAuthority(nameservers, contact);
          if (valid === undefined) {
            found.block = typeof block === "string" ? block : "Enter a block of addresses.";
          }
          setProblems(found);
          create.clear();
          if (Object.keys(found).length === 0) create.run(create.unsure);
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
                ? "Optional. Assign the created reverse zones to a tenant."
                : "Reverse zones will belong to this tenant."
            }
          />
        )}
        <TextField
          code
          label="Block of addresses"
          placeholder="192.0.2.0/24 or 2001:db8::/48"
          required
          value={text}
          onChange={(value) => {
            setText(value);
            setExisting([]);
            create.settle();
            setProblems({});
          }}
          error={problem("block") ?? nameProblem}
        />
        <div role="status">
          {zones.length > 0 && (
            <div className="preview">
              <p>
                {zones.length === 1
                  ? "This zone will be created:"
                  : `The prefix falls between two labels, so ${String(zones.length)} zones cover it:`}
              </p>
              <ul className="code-list">
                {zones.slice(0, 8).map((z) => (
                  <li key={z}>
                    <code>{z}</code>
                    {existing.includes(z) && " (already exists)"}
                  </li>
                ))}
              </ul>
              {zones.length > 8 && <p>and {zones.length - 8} more.</p>}
            </div>
          )}
        </div>
        {valid && isClassless(valid) && (
          <Notice tone="info" title="This block is smaller than /24">
            <p>
              Whoever holds the zone of the whole /24 must delegate this one to your name servers
              and add a CNAME for each address, as RFC 2317 describes.
            </p>
          </Notice>
        )}
        <AuthorityFields
          nameservers={nameservers}
          contact={contact}
          onNameservers={setNameservers}
          onContact={setContact}
          problem={problem}
        />
        <ChangeError
          title={zones.length === 1 ? "Could not create the zone" : "No zone was created"}
          change={create}
          advice="What you typed is kept. Try again: they are created together, so if the server says that all of them exist, the first attempt created them."
        >
          {existing.length > 0 && (
            <p>
              Already there, and left as they are: {existing.join(", ")}.
              {missing.length > 0 && " You can create only the others."}
            </p>
          )}
        </ChangeError>
        <div className="row">
          <Button type="submit" look="primary" isPending={create.pending}>
            {wanted.length < zones.length
              ? `Create only the ${wanted.length === 1 ? "other zone" : `other ${String(wanted.length)} zones`}`
              : zones.length > 1
                ? `Create ${String(zones.length)} zones`
                : "Create zone"}
          </Button>
          <Link to="/zones">Cancel</Link>
        </div>
      </form>
    </Page>
  );
}
