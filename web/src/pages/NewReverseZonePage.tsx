import { useState } from "react";
import { Link, useNavigate } from "react-router";
import { api, fieldError } from "../api/client";
import { isClassless, parseBlock, reverseZones } from "../dns/ip";
import { contactName } from "../dns/mailbox";
import { useAction } from "../hooks/useAction";
import { Page } from "../layout/Page";
import { ActionError } from "../ui/Async";
import { Button } from "../ui/Button";
import { Notice } from "../ui/Notice";
import { TextField } from "../ui/fields";
import { useNotify } from "../ui/notifications";
import { useUnsaved } from "../ui/unsaved";
import { checkAuthority, splitNames } from "./authority";
import { AuthorityFields } from "./AuthorityFields";
import { zonePath } from "./zone/path";

/** Creates the reverse zones that cover a block of addresses. */
export function NewReverseZonePage() {
  const navigate = useNavigate();
  const notify = useNotify();
  const [text, setText] = useState("");
  const [nameservers, setNameservers] = useState("");
  const [contact, setContact] = useState("");
  const [problems, setProblems] = useState<Record<string, string>>({});
  const typed = text !== "" || nameservers !== "" || contact !== "";
  const { forget } = useUnsaved(typed ? "The new reverse zone" : undefined);
  const [created, setCreated] = useState<string[]>([]);

  const block = text.trim() === "" ? undefined : parseBlock(text);
  const valid = typeof block === "object" ? block : undefined;
  const zones = valid ? reverseZones(valid) : [];

  const create = useAction(async () => {
    for (const name of zones.filter((z) => !created.includes(z))) {
      await api.createZone({
        name,
        nameservers: splitNames(nameservers),
        contact: contactName(contact),
      });
      setCreated((done) => [...done, name]);
    }
    const [only] = zones;
    notify(zones.length === 1 ? "Reverse zone created." : `${String(zones.length)} zones created.`);
    forget();
    await navigate(
      zones.length === 1 && only !== undefined ? zonePath(only) : "/zones?search=.arpa",
    );
  });
  const problem = (field: string) => problems[field] ?? fieldError(create.error, field);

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
          if (Object.keys(found).length === 0) create.run();
        }}
      >
        <TextField
          code
          label="Block of addresses"
          placeholder="192.0.2.0/24 or 2001:db8::/48"
          required
          value={text}
          onChange={(value) => {
            setText(value);
            setCreated([]);
            setProblems({});
          }}
          error={problem("block") ?? problem("name")}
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
                    {created.includes(z) && " (created)"}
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
        <ActionError
          title={
            created.length === 0
              ? "Could not create the zone"
              : `Created ${String(created.length)} of ${String(zones.length)} zones, then it stopped`
          }
          error={create.error}
        />
        <div className="row">
          <Button type="submit" look="primary" isPending={create.pending}>
            {zones.length > 1 ? `Create ${String(zones.length)} zones` : "Create zone"}
          </Button>
          <Link to="/zones">Cancel</Link>
        </div>
      </form>
    </Page>
  );
}
