import { useState } from "react";
import { Link, useNavigate } from "react-router";
import { api, ApiError, fieldError, mayBeDone } from "../api/client";
import { isClassless, parseBlock, reverseZones } from "../dns/ip";
import { contactName } from "../dns/mailbox";
import { useAction } from "../hooks/useAction";
import { Page } from "../layout/Page";
import { ChangeError } from "../ui/Async";
import { Button } from "../ui/Button";
import { Notice } from "../ui/Notice";
import { TextField } from "../ui/fields";
import { useNotify } from "../ui/notifications";
import { useUnsaved } from "../ui/unsaved";
import { checkAuthority, splitNames } from "./authority";
import { AuthorityFields } from "./AuthorityFields";
import { zonePath } from "./zone/path";

/** What became of each zone of the block. The ones that are not here were not sent. */
type Outcome =
  | "created"
  /** Nobody said whether it was created. */
  | "unsure"
  /** It existed when it was sent again: it may be from the attempt that had no answer. */
  | "there"
  | "refused";

const outcomes: Record<Outcome, string> = {
  created: "created",
  unsure: "may have been created",
  there: "was already there",
  refused: "not created",
};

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
  const [results, setResults] = useState<ReadonlyMap<string, Outcome>>(new Map());

  const block = text.trim() === "" ? undefined : parseBlock(text);
  const valid = typeof block === "object" ? block : undefined;
  const zones = valid ? reverseZones(valid) : [];

  const create = useAction(async () => {
    const now = new Map(results);
    const mark = (name: string, outcome: Outcome) => {
      now.set(name, outcome);
      setResults(new Map(now));
    };
    for (const name of zones) {
      const before = now.get(name);
      if (before === "created" || before === "there") continue;
      try {
        await api.createZone({
          name,
          nameservers: splitNames(nameservers),
          contact: contactName(contact),
        });
        mark(name, "created");
      } catch (error) {
        const exists = error instanceof ApiError && error.code === "zone_exists";
        if (before === "unsure" && exists) {
          mark(name, "there");
          continue;
        }
        if (mayBeDone(error)) mark(name, "unsure");
        else if (before !== "unsure") mark(name, "refused");
        throw error;
      }
    }
    const [only] = zones;
    const there = namesOf(now, "there").length;
    if (zones.length === 1) {
      notify(there === 0 ? "Reverse zone created." : "The reverse zone was already there.");
    } else {
      const text = `${String(zones.length - there)} zones created`;
      notify(there === 0 ? `${text}.` : `${text}, ${String(there)} already there.`);
    }
    forget();
    await navigate(
      zones.length === 1 && only !== undefined ? zonePath(only) : "/zones?search=.arpa",
    );
  });
  const created = namesOf(results, "created").length;
  const unsure = namesOf(results, "unsure");
  const there = namesOf(results, "there");
  const refused = namesOf(results, "refused");
  const unsent = zones.filter((z) => !results.has(z)).length;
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
            setResults(new Map());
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
                {zones.slice(0, 8).map((z) => {
                  const outcome = results.get(z);
                  return (
                    <li key={z}>
                      <code>{z}</code>
                      {outcome !== undefined && ` (${outcomes[outcome]})`}
                    </li>
                  );
                })}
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
          title={
            created === 0
              ? "Could not create the zone"
              : `Created ${String(created)} of ${String(zones.length)} zones, then it stopped`
          }
          change={create}
          advice="What you typed is kept. Try again: the zones that were created are not sent again, and one that is already there is left as it is."
        >
          {zones.length > 1 && (
            <ul className="lost">
              <li>
                Created: {created} of {zones.length}.
              </li>
              {there.length > 0 && <li>Already there: {there.join(", ")}.</li>}
              {unsure.length > 0 && <li>May have been created: {unsure.join(", ")}.</li>}
              {refused.length > 0 && <li>Not created: {refused.join(", ")}.</li>}
              <li>Not sent: {unsent}.</li>
            </ul>
          )}
        </ChangeError>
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

function namesOf(results: ReadonlyMap<string, Outcome>, wanted: Outcome): string[] {
  return [...results].filter(([, outcome]) => outcome === wanted).map(([name]) => name);
}
