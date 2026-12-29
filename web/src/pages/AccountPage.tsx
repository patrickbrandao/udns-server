import { useState } from "react";
import { Link } from "react-router";
import { api, ApiError, fieldError } from "../api/client";
import type { CreatedToken, NewToken, Role, Token } from "../api/types";
import { unsureOf, useAction } from "../hooks/useAction";
import { usePages, type Pages } from "../hooks/usePages";
import { Page } from "../layout/Page";
import { useAccount } from "../session/context";
import { ChangeError, PagesView } from "../ui/Async";
import { Badge } from "../ui/Badge";
import { Button } from "../ui/Button";
import { Data, DataList } from "../ui/Data";
import { ConfirmDialog } from "../ui/ConfirmDialog";
import { Dialog } from "../ui/Dialog";
import { endOfDay, expiryError, expiryHint } from "../ui/expiry";
import { Radios, SelectField, TextAreaField, TextField } from "../ui/fields";
import { useNotify } from "../ui/notifications";
import { OnTheList } from "../ui/OnTheList";
import { useUnsaved } from "../ui/unsaved";
import { SecretDialog } from "../ui/SecretDialog";
import { Cell, HeaderCell, Row, Table } from "../ui/Table";
import { Time } from "../ui/Timestamp";
import { joined, plain, type Untrusted } from "../untrusted";
import { AcmeFields, Reach } from "./zone/TsigKeysPage";

/** The account in use: its data, password and API tokens. */
export function AccountPage() {
  const account = useAccount();
  const notify = useNotify();
  const pages = usePages("tokens", (cursor, signal) => api.tokens(cursor, signal));
  const [creating, setCreating] = useState(false);
  const [created, setCreated] = useState<CreatedToken>();
  const [deleting, setDeleting] = useState<Token>();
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
                    {token.zones === null ? "All of yours" : <DataList values={token.zones} />}
                  </Cell>
                  <Cell label="Can change">
                    <Reach
                      acmeOnly={token.acme_only}
                      acmeName={token.acme_name}
                      rules={token.rules}
                      readOnly={token.role === "viewer"}
                    />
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

interface NewTokenDialogProps {
  onCreated: (token: CreatedToken) => void;
  onClose: () => void;
  /** The list where it will be. */
  pages: Pages<Token>;
}

function NewTokenDialog({ onCreated, onClose, pages }: NewTokenDialogProps) {
  const { administrator } = useAccount();
  // What the account may do in its zones: one of a page that was not read may have another role.
  const own = usePages("own-zones", (cursor, signal) => api.zones("", cursor, signal));
  const edits = administrator || own.hasMore || (own.items ?? []).some((z) => z.role === "editor");
  const allowed: Role[] = administrator
    ? ["viewer", "editor", "administrator"]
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
  const [expires, setExpires] = useState("");
  const [noZones, setNoZones] = useState(false);
  const [badExpiry, setBadExpiry] = useState<string>();

  const typed = [name, zones, acmeName, expires].some((text) => text !== "");
  const chosen = role !== "viewer" || scope !== "some" || acmeOnly;
  const { guard } = useUnsaved(typed || chosen ? "The new token" : undefined);
  const close = () => {
    guard(onClose);
  };
  const list = zones.split(/[\s,]+/).filter((z) => z !== "");
  const create = useAction(async () => {
    const acme = role === "editor" && acmeOnly;
    const below = acmeName.trim();
    const token: NewToken = {
      name: name.trim(),
      role,
      zones: scope === "all" ? null : list,
      acme_only: acme,
      acme_name: acme && below !== "" ? below : null,
      expires_at: endOfDay(expires),
    };
    setSent({ name: name.trim(), zones: list });
    onCreated(await unsureOf(api.createToken(token), pages.reload));
  });
  const problem = (field: string) => fieldError(create.error, field);
  const known = ["name", "role", "zones", "acme_name", "expires_at"].some(
    (f) => problem(f) !== undefined,
  );

  return (
    <Dialog title="New API token" onClose={close}>
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          const missing = scope === "some" && list.length === 0;
          const dateProblem = expiryError(expires);
          setNoZones(missing);
          setBadExpiry(dateProblem);
          if (!missing && dateProblem === undefined) create.run();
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
            setRole(value as Role);
          }}
          error={problem("role")}
        />
        <Radios
          legend="Zones"
          value={scope}
          options={[
            { value: "some", label: "Only these" },
            { value: "all", label: "All of yours", hint: "Also the ones you receive later." },
          ]}
          onChange={setScope}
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
        {role === "editor" && (
          <AcmeFields
            acmeOnly={acmeOnly}
            acmeName={acmeName}
            onAcmeOnly={setAcmeOnly}
            onAcmeName={setAcmeName}
            error={problem("acme_name")}
          />
        )}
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
