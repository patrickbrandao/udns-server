import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { api, ApiError, fieldError } from "../api/client";
import type { Permission, User } from "../api/types";
import { useAction } from "../hooks/useAction";
import { usePages } from "../hooks/usePages";
import { useResource, type Resource } from "../hooks/useResource";
import { Page } from "../layout/Page";
import { useAccount } from "../session/context";
import { ActionError, PagesView, ResourceView } from "../ui/Async";
import { Button } from "../ui/Button";
import { ConfirmDialog } from "../ui/ConfirmDialog";
import { Dialog } from "../ui/Dialog";
import { Checkbox, SelectField, TemporaryPasswordField, TextField } from "../ui/fields";
import { Notice } from "../ui/Notice";
import { useNotify } from "../ui/notifications";
import { useUnsaved, useUnsavedRegistry } from "../ui/unsaved";
import { Cell, HeaderCell, Row, Table } from "../ui/Table";
import { zonePath } from "./zone/path";

/** One account: data, state, password and the zones it reaches. */
export function UserPage() {
  const { user: username = "" } = useParams();
  const resource = useResource(`user/${username}`, (signal) => api.user(username, signal));
  if (resource.error instanceof ApiError && resource.error.status === 404) {
    return (
      <Page title="Account not found">
        <p>
          There is no account <code>{username}</code>.
        </p>
        <p>
          <Link to="/users">Go to the accounts</Link>
        </p>
      </Page>
    );
  }
  return (
    <Page title={`Account ${username}`}>
      <ResourceView what="the account" resource={resource}>
        {(user) => (
          <div className="stack-wide">
            <Details key={user.username} user={user} resource={resource} />
            {user.administrator ? (
              <section aria-labelledby="permissions">
                <h2 id="permissions">Zones</h2>
                <p>An administrator reaches every zone.</p>
              </section>
            ) : (
              <Permissions username={user.username} />
            )}
            <Danger user={user} resource={resource} />
          </div>
        )}
      </ResourceView>
    </Page>
  );
}

function Details({ user, resource }: { user: User; resource: Resource<User> }) {
  const notify = useNotify();
  const [email, setEmail] = useState(user.email ?? "");
  const [administrator, setAdministrator] = useState(user.administrator);
  const changed = email.trim() !== (user.email ?? "") || administrator !== user.administrator;
  useUnsaved(changed ? `The details of ${user.username}` : undefined);
  const save = useAction(async () => {
    const typed = email.trim();
    const next = await api.updateUser(user, {
      email: typed === "" ? null : typed,
      administrator,
    });
    resource.replace(next);
    notify(`Account ${user.username} saved.`);
  });
  const conflict = save.error instanceof ApiError && save.error.code === "version_conflict";
  return (
    <section aria-labelledby="details" className="form-narrow">
      <h2 id="details">Details</h2>
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          save.run();
        }}
      >
        <TextField
          label="Email"
          type="email"
          autoComplete="off"
          hint={conflict ? `Current value on the server: ${user.email ?? "none"}` : "Optional."}
          value={email}
          onChange={setEmail}
        />
        <Checkbox
          label="Administrator"
          hint={
            conflict
              ? `Current value on the server: ${user.administrator ? "yes" : "no"}`
              : "Sees and changes every zone, account and server."
          }
          checked={administrator}
          onChange={setAdministrator}
        />
        {conflict ? (
          <Notice tone="warning" alert title="Nothing was saved: somebody changed this account">
            <p>What you typed is kept. Read the current values, and then save again.</p>
            <Button small onPress={resource.reload}>
              Read the current values
            </Button>
          </Notice>
        ) : (
          <ActionError title="Could not save the account" error={save.error} />
        )}
        <div>
          <Button type="submit" look="primary" isPending={save.pending}>
            Save
          </Button>
        </div>
      </form>
    </section>
  );
}

type ZoneRole = Permission["role"];
const zoneRoles = [
  { value: "viewer", label: "Viewer: only reads" },
  { value: "editor", label: "Editor: changes records" },
] as const;

function Permissions({ username }: { username: string }) {
  const notify = useNotify();
  const pages = usePages(`permissions/${username}`, (_, signal) =>
    api.permissions(username, signal),
  );
  const [zone, setZone] = useState("");
  const [role, setRole] = useState<ZoneRole>("viewer");
  const [empty, setEmpty] = useState(false);
  useUnsaved(zone.trim() === "" ? undefined : `The access to ${zone.trim()}`);

  const set = useAction(async (name: string, next: ZoneRole, current: Permission | null) => {
    await api.setPermission(username, name, next, current);
    if (current === null) setZone("");
    notify(`${username} is now ${next} in ${name}.`);
    pages.reload();
  });
  const remove = useAction(async (permission: Permission) => {
    await api.deletePermission(username, permission);
    notify(`${username} no longer reaches ${permission.zone}.`);
    pages.reload();
  });
  const zoneProblem = empty ? "Enter the name of a zone." : fieldError(set.error, "zone");

  return (
    <section aria-labelledby="permissions">
      <h2 id="permissions">Zones</h2>
      <PagesView
        what="permissions"
        pages={pages}
        empty={<p>This account reaches no zone yet. Give it one below.</p>}
      >
        {(permissions) => (
          <Table label="Permissions" columns={["Zone", "Role", "Actions"]}>
            {permissions.map((permission) => {
              const other = permission.role === "editor" ? "viewer" : "editor";
              return (
                <Row key={permission.zone}>
                  <HeaderCell className="code">
                    <Link to={zonePath(permission.zone)}>{permission.zone}</Link>
                  </HeaderCell>
                  <Cell label="Role">{permission.role}</Cell>
                  <Cell className="cell-actions">
                    <Button
                      small
                      aria-label={`Make ${other} in ${permission.zone}`}
                      onPress={() => {
                        set.run(permission.zone, other, permission);
                      }}
                    >
                      Make {other}
                    </Button>
                    <Button
                      small
                      aria-label={`Remove access to ${permission.zone}`}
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
        )}
      </PagesView>
      <ActionError title="Could not remove the access" error={remove.error} />
      {zoneProblem === undefined && (
        <ActionError title="Could not change the access" error={set.error} />
      )}
      <form
        noValidate
        className="inline-form"
        onSubmit={(e) => {
          e.preventDefault();
          const name = zone.trim().toLowerCase();
          setEmpty(name === "");
          if (name !== "") {
            set.run(name, role, pages.items?.find((p) => p.zone === name) ?? null);
          }
        }}
      >
        <TextField
          code
          label="Give access to the zone"
          placeholder="example.net"
          value={zone}
          onChange={setZone}
          error={zoneProblem}
        />
        <SelectField
          label="As"
          value={role}
          options={zoneRoles}
          onChange={(value) => {
            setRole(value as ZoneRole);
          }}
        />
        <Button type="submit" isPending={set.pending}>
          Give access
        </Button>
      </form>
    </section>
  );
}

function Danger({ user, resource }: { user: User; resource: Resource<User> }) {
  const navigate = useNavigate();
  const notify = useNotify();
  const { forget } = useUnsavedRegistry();
  const self = useAccount().username === user.username;
  const [resetting, setResetting] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const toggle = useAction(async () => {
    resource.replace(await api.updateUser(user, { active: !user.active }));
    notify(user.active ? `${user.username} can no longer sign in.` : `${user.username} is active.`);
  });
  return (
    <section aria-labelledby="access">
      <h2 id="access">Access</h2>
      <ActionError title="Could not change the account" error={toggle.error} />
      <div className="row">
        <Button
          onPress={() => {
            setResetting(true);
          }}
        >
          Reset password…
        </Button>
        {!self && (
          <>
            <Button isPending={toggle.pending} onPress={toggle.run}>
              {user.active ? "Deactivate" : "Activate"}
            </Button>
            <Button
              look="danger"
              onPress={() => {
                setDeleting(true);
              }}
            >
              Delete account…
            </Button>
          </>
        )}
      </div>
      {self && <p className="muted">You cannot deactivate or delete the account you are using.</p>}
      {resetting && (
        <ResetDialog
          user={user}
          onClose={() => {
            setResetting(false);
          }}
          onDone={(next) => {
            resource.replace(next);
            setResetting(false);
            notify(`Password of ${user.username} reset.`);
          }}
        />
      )}
      {deleting && (
        <ConfirmDialog
          title="Delete account"
          action="Delete account"
          failure="Could not delete the account"
          typed={{ label: `Type ${user.username} to confirm`, value: user.username }}
          onClose={() => {
            setDeleting(false);
          }}
          onConfirm={async () => {
            await api.deleteUser(user);
            // Leaving must not ask about changes to an account that no longer exists.
            forget();
            notify(`Account ${user.username} deleted.`);
            await navigate("/users");
          }}
        >
          <p>
            Its password, email, tokens and permissions are removed. The user name stays in the
            history and in the audit log until they expire.
          </p>
        </ConfirmDialog>
      )}
    </section>
  );
}

interface ResetDialogProps {
  user: User;
  onDone: (user: User) => void;
  onClose: () => void;
}

function ResetDialog({ user, onDone, onClose }: ResetDialogProps) {
  const [password, setPassword] = useState("");
  const { guard } = useUnsaved(password === "" ? undefined : "The temporary password");
  const close = () => {
    guard(onClose);
  };
  const reset = useAction(async () => {
    onDone(await api.updateUser(user, { password }));
  });
  const problem = fieldError(reset.error, "password");
  return (
    <Dialog title="Reset password" onClose={close}>
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          reset.run();
        }}
      >
        <p>
          The sessions of <strong>{user.username}</strong> end, and the person must choose another
          password on the next sign-in.
        </p>
        <TemporaryPasswordField
          autoFocus
          hint="From 12 to 128 characters."
          value={password}
          onChange={setPassword}
          error={problem}
        />
        {problem === undefined && (
          <ActionError title="Could not reset the password" error={reset.error} />
        )}
        <div className="dialog-actions">
          <Button onPress={close}>Cancel</Button>
          <Button type="submit" look="primary" isPending={reset.pending}>
            Reset password
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
