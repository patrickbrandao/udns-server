import { useState } from "react";
import { Link, useNavigate } from "react-router";
import { api, fieldError } from "../api/client";
import { contactName } from "../dns/mailbox";
import { nameError } from "../dns/names";
import { useAction } from "../hooks/useAction";
import { Page } from "../layout/Page";
import { ChangeError } from "../ui/Async";
import { Button } from "../ui/Button";
import { Data } from "../ui/Data";
import { TextField } from "../ui/fields";
import { useNotify } from "../ui/notifications";
import { useUnsaved } from "../ui/unsaved";
import { checkAuthority, splitNames } from "./authority";
import { AuthorityFields } from "./AuthorityFields";
import { zonePath } from "./zone/path";

export function NewZonePage() {
  const navigate = useNavigate();
  const notify = useNotify();
  const [name, setName] = useState("");
  const [nameservers, setNameservers] = useState("");
  const [contact, setContact] = useState("");
  const [problems, setProblems] = useState<Record<string, string>>({});
  const typed = name !== "" || nameservers !== "" || contact !== "";
  const { forget } = useUnsaved(typed ? "The new zone" : undefined);
  const create = useAction(async () => {
    const { items } = await api.createZones({
      names: [name.trim()],
      nameservers: splitNames(nameservers),
      contact: contactName(contact),
    });
    notify(
      <>
        Zone <Data value={items[0]?.name ?? name.trim()} /> created.
      </>,
    );
    forget();
    await navigate(zonePath(items[0]?.name ?? name.trim()));
  });
  const problem = (field: string) => problems[field] ?? fieldError(create.error, field);
  const known = ["names", "nameservers", "contact"].some((f) => fieldError(create.error, f));

  return (
    <Page title="New zone">
      <form
        className="stack form-narrow"
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          const found = checkAuthority(nameservers, contact);
          const badName = nameError(name.trim());
          if (badName !== undefined) found.names = badName;
          setProblems(found);
          create.clear();
          if (Object.keys(found).length === 0) create.run();
        }}
      >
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
        <AuthorityFields
          nameservers={nameservers}
          contact={contact}
          onNameservers={setNameservers}
          onContact={setContact}
          problem={problem}
        />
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
