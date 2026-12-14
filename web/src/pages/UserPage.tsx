import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { api, ApiError, currentUser, fieldError, mayBeDone } from "../api/client";
import type { Permission, User, ZoneRole } from "../api/types";
import { useAction } from "../hooks/useAction";
import { useEdits } from "../hooks/useEdits";
import { usePages } from "../hooks/usePages";
import { useResource, type Resource } from "../hooks/useResource";
import { Page } from "../layout/Page";
import { useAccount, useSession } from "../session/context";
import { ChangeError, PagesView, ResourceView } from "../ui/Async";
import { Button } from "../ui/Button";
import { Data } from "../ui/Data";
import { ConfirmDialog } from "../ui/ConfirmDialog";
import { Dialog } from "../ui/Dialog";
import { Checkbox, SelectField, TemporaryPasswordField, TextField } from "../ui/fields";
import { Notice } from "../ui/Notice";
import { useNotify } from "../ui/notifications";
import { useUnsaved, useUnsavedRegistry } from "../ui/unsaved";
import { Cell, HeaderCell, Row, Table } from "../ui/Table";
import { exact, keyOf, plain, raw, type AnyText, type Untrusted } from "../untrusted";
import { zonePath } from "./zone/path";

/** One account: data, state, password and the zones it reaches. */
export function UserPage() {
  const { user: username = "" } = useParams();
  const resource = useResource(`user/${username}`, (signal) => api.user(username, signal));
  if (resource.error instanceof ApiError && resource.error.status === 404) {
    return (
      <Page title="Account not found">
        <p>
          There is no account{" "}
          <code>
            <Data value={username} />
          </code>
          .
        </p>
        <p>
          <Link to="/users">Go to the accounts</Link>
        </p>
      </Page>
    );
  }
  return (
    <Page
      title={`Account ${plain(username)}`}
      heading={
        <>
          Account <Data value={username} />
        </>
      }
    >
      <ResourceView what="the account" resource={resource}>
        {(user) => (
          <div className="stack-wide">
            <Details key={keyOf(user.username)} user={user} resource={resource} />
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

/** What the form of the details changes. The email is a text: empty when there is none. */
interface DetailsValues {
  email: string;
  administrator: boolean;
}

const detailsOf = ({ email, administrator }: User): DetailsValues => ({
  email: exact(email ?? ""),
  administrator,
});

const fields = ["email", "administrator"] as const;

function Details({ user, resource }: { user: User; resource: Resource<User> }) {
  const notify = useNotify();
  const navigate = useNavigate();
  const { update } = useSession();
  const { forget } = useUnsavedRegistry();
  const self = raw(useAccount().username) === raw(user.username);
  const edits = useEdits(detailsOf(user), user);
  const { values, set, changes, isDisputed } = edits;
  const changed = Object.keys(changes).length > 0;
  useUnsaved(changed ? `The details of ${plain(user.username)}` : undefined);

  const take = (next: User, sent: Partial<DetailsValues>) => {
    resource.replace(next);
    edits.settle(sent, detailsOf(next));
  };
  const save = useAction(async () => {
    const { email, ...others } = changes;
    edits.start();
    let next;
    try {
      next = await api.updateUser(user, {
        ...others,
        ...(email === undefined ? {} : { email: email === "" ? null : email }),
      });
    } catch (error) {
      const current = currentUser(error);
      if (current === undefined) {
        if (mayBeDone(error)) resource.drop();
        edits.fail(mayBeDone(error));
        throw error;
      }
      // The fields that nobody touched here follow it, and it is beside the ones that differ.
      const there = detailsOf(current);
      const done = fields.every((f) => changes[f] === undefined || changes[f] === there[f]);
      take(current, done ? changes : {});
      if (!done) throw error;
      notify(
        <>
          Account <Data value={user.username} /> already has these values.
        </>,
      );
      return;
    }
    if (self && !next.administrator) {
      // This page is not for this account anymore. What was typed here since then cannot be saved.
      forget();
      notify("You are not an administrator anymore.");
      await navigate("/account");
    } else {
      take(next, changes);
      notify(
        <>
          Account <Data value={user.username} /> saved.
        </>,
      );
    }
    if (self) {
      const { username, email: address, administrator, must_change_password } = next;
      update({ username, email: address, administrator, must_change_password });
    }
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
          if (changed) save.run();
          else {
            save.settle();
            notify("There is nothing to save: no field is different.");
          }
        }}
      >
        <TextField
          label="Email"
          type="email"
          autoComplete="off"
          hint={
            isDisputed("email") ? (
              <>
                Current value on the server: <Data value={user.email ?? "none"} />
              </>
            ) : (
              "Optional."
            )
          }
          value={values.email}
          onChange={(value) => {
            set("email", value);
          }}
          error={fieldError(save.error, "email")}
        />
        <Checkbox
          label="Administrator"
          hint="Sees and changes every zone, account and server."
          checked={values.administrator}
          onChange={(value) => {
            set("administrator", value);
          }}
        />
        {conflict ? (
          <Notice
            tone="warning"
            alert
            title={
              save.unsure
                ? "Nothing was saved now: this account changed after you read it"
                : "Nothing was saved: somebody changed this account"
            }
          >
            {save.unsure && <p>It may have been your earlier attempt, or somebody else.</p>}
            {currentUser(save.error) === undefined ? (
              <>
                <p>What you changed is kept. Read the current values, and then save again.</p>
                <Button
                  small
                  onPress={() => {
                    save.settle();
                    resource.reload();
                  }}
                >
                  Read the current values
                </Button>
              </>
            ) : (
              <p>
                What you changed is kept, and the rest is now as the server has it. Look at it, and
                then save again.
              </p>
            )}
          </Notice>
        ) : (
          <ChangeError
            title="Could not save the account"
            change={save}
            known={fieldError(save.error, "email") !== undefined}
            advice="What you typed is kept. Save again: if it was already saved, the server refuses to do it twice, and you can compare."
            onRead={() => {
              save.settle();
              resource.reload();
            }}
          />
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

const zoneRoles = [
  { value: "viewer", label: "Viewer: only reads" },
  { value: "editor", label: "Editor: changes records" },
] as const;

/** The name of a zone, as it is sent. */
const nameOf = (typed: string) => raw(typed.trim().toLowerCase());

function Permissions({ username }: { username: Untrusted }) {
  const notify = useNotify();
  const pages = usePages(`permissions/${keyOf(username)}`, (cursor, signal) =>
    api.permissions(username, cursor, signal),
  );
  const [zone, setZone] = useState("");
  const [role, setRole] = useState<ZoneRole>("viewer");
  const [empty, setEmpty] = useState(false);
  useUnsaved(zone.trim() === "" ? undefined : `The access to ${plain(zone.trim())}`);

  /** Whether the last change was of a zone that is not on the list. */
  const [adding, setAdding] = useState(false);
  const set = useAction(async (name: AnyText, next: ZoneRole, current: Permission | null) => {
    setAdding(current === null);
    await api.setPermission(username, name, next, current);
    // Another one may have been typed since then.
    if (current === null) setZone((typed) => (nameOf(typed) === raw(name) ? "" : typed));
    notify(
      <>
        <Data value={username} /> is now {next} in <Data value={name} />.
      </>,
    );
    pages.reload();
  });
  const remove = useAction(async (permission: Permission) => {
    await api.deletePermission(username, permission);
    notify(
      <>
        <Data value={username} /> no longer reaches <Data value={permission.zone} />.
      </>,
    );
    pages.reload();
  });
  const readZones = pages.hasMore
    ? "The list above may be old, and does not have every zone: read it before you try again."
    : "The list above may be old: read it before you try again.";
  const noZone = adding && set.error instanceof ApiError && set.error.code === "not_found";
  const zoneProblem = empty
    ? "Enter the name of a zone."
    : noZone
      ? "There is no zone with this name, or the account was deleted."
      : undefined;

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
                <Row key={keyOf(permission.zone)}>
                  <HeaderCell className="code">
                    <Link to={zonePath(permission.zone)}>
                      <Data value={permission.zone} />
                    </Link>
                  </HeaderCell>
                  <Cell label="Role">{permission.role}</Cell>
                  <Cell className="cell-actions">
                    <Button
                      small
                      aria-label={`Make ${other} in ${plain(permission.zone)}`}
                      onPress={() => {
                        set.run(permission.zone, other, permission);
                      }}
                    >
                      Make {other}
                    </Button>
                    <Button
                      small
                      aria-label={`Remove access to ${plain(permission.zone)}`}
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
      <ChangeError
        title="Could not remove the access"
        change={remove}
        advice={readZones}
        onRead={() => {
          remove.settle();
          pages.reload();
        }}
      />
      <ChangeError
        title="Could not change the access"
        change={set}
        known={zoneProblem !== undefined}
        advice={readZones}
        onRead={() => {
          set.settle();
          pages.reload();
        }}
      />
      <form
        noValidate
        className="inline-form"
        onSubmit={(e) => {
          e.preventDefault();
          const name = exact(nameOf(zone));
          setEmpty(name === "");
          if (name !== "") {
            set.run(name, role, pages.items?.find((p) => raw(p.zone) === raw(name)) ?? null);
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
    notify(
      <>
        <Data value={user.username} /> {user.active ? "can no longer sign in" : "is active"}.
      </>,
    );
  });
  return (
    <section aria-labelledby="access">
      <h2 id="access">Access</h2>
      <ChangeError
        title="Could not change the account"
        change={toggle}
        advice="Read the account before you try again."
        onRead={() => {
          toggle.settle();
          resource.reload();
        }}
      />
      <div className="row">
        {!self && (
          <>
            <Button
              onPress={() => {
                setResetting(true);
              }}
            >
              Reset password…
            </Button>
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
      {self && (
        <p className="muted">
          You cannot deactivate or delete the account you are using. Its password takes the current
          one:{" "}
          <Link to="/password" state={{ from: "/account" }}>
            change it here
          </Link>
          .
        </p>
      )}
      {resetting && (
        <ResetDialog
          user={user}
          onClose={() => {
            setResetting(false);
          }}
          onRead={resource.reload}
          onDone={(next) => {
            resource.replace(next);
            setResetting(false);
            notify(
              <>
                Password of <Data value={user.username} /> reset.
              </>,
            );
          }}
        />
      )}
      {deleting && (
        <ConfirmDialog
          title="Delete account"
          action="Delete account"
          failure="Could not delete the account"
          typed={user.username}
          onClose={() => {
            setDeleting(false);
          }}
          onRead={resource.reload}
          onConfirm={async () => {
            await api.deleteUser(user);
            // Leaving must not ask about changes to an account that no longer exists.
            forget();
            notify(
              <>
                Account <Data value={user.username} /> deleted.
              </>,
            );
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
  /** Reads the account again, after an attempt that failed. */
  onRead: () => void;
}

function ResetDialog({ user, onDone, onClose, onRead }: ResetDialogProps) {
  const [password, setPassword] = useState("");
  const { guard } = useUnsaved(password === "" ? undefined : "The temporary password");
  const reset = useAction(async () => {
    onDone(await api.updateUser(user, { password }));
  });
  const close = () => {
    guard(() => {
      onClose();
      if (reset.error !== undefined) onRead();
    });
  };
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
          The sessions of{" "}
          <strong>
            <Data value={user.username} />
          </strong>{" "}
          end, and the person must choose another password on the next sign-in.
        </p>
        <TemporaryPasswordField
          autoFocus
          hint="From 12 to 128 characters."
          value={password}
          onChange={setPassword}
          error={problem}
        />
        <ChangeError
          title="Could not reset the password"
          change={reset}
          known={problem !== undefined}
          advice="If it was done, the password is the one you typed. Try again: the server refuses to do it twice, because the account changed. To choose another one after that, close this and open it again."
          // Not after an attempt without an answer: it is the old version that stops a second one.
          {...(reset.unsure ? {} : { onRead })}
        />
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
