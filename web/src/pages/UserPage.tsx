import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import {
  api,
  ApiError,
  currentTenantMember,
  currentUser,
  fieldError,
  mayBeDone,
} from "../api/client";
import type { TenantRole, User } from "../api/types";
import { useAction } from "../hooks/useAction";
import { useEdits } from "../hooks/useEdits";
import { usePages } from "../hooks/usePages";
import { useResource, type Resource } from "../hooks/useResource";
import { Page } from "../layout/Page";
import { useAccount, useSession } from "../session/context";
import { ChangeError, ResourceView } from "../ui/Async";
import { Badge } from "../ui/Badge";
import { Button } from "../ui/Button";
import { Data } from "../ui/Data";
import { ConfirmDialog } from "../ui/ConfirmDialog";
import { Dialog } from "../ui/Dialog";
import { Checkbox, SelectField, TemporaryPasswordField, TextField } from "../ui/fields";
import { Notice } from "../ui/Notice";
import { useNotify } from "../ui/notifications";
import { useUnsaved, useUnsavedRegistry } from "../ui/unsaved";
import { Cell, HeaderCell, Row, Table } from "../ui/Table";
import { exact, keyOf, plain, raw } from "../untrusted";
import { GroupPermissionsSection, ZonePermissionsSection } from "./PermissionsMatrix";
import { tenantPath } from "./tenants/path";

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
                <h2 id="permissions">Zone &amp; view permissions</h2>
                <p>An administrator reaches every zone, record group, and tenant.</p>
              </section>
            ) : (
              <>
                <ZonePermissionsSection username={user.username} />
                <GroupPermissionsSection username={user.username} />
                <UserTenantsSection user={user} onChanged={resource.reload} />
              </>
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
  const ownAccount = useAccount();
  const self = raw(ownAccount.username) === raw(user.username);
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
      update({
        ...ownAccount,
        username,
        email: address,
        administrator,
        must_change_password,
      });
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

const tenantRoleOptions = [
  { value: "tenant_viewer", label: "Tenant viewer" },
  { value: "tenant_editor", label: "Tenant editor" },
  { value: "tenant_admin", label: "Tenant administrator" },
] as const;

function UserTenantsSection({ user, onChanged }: { user: User; onChanged: () => void }) {
  const notify = useNotify();
  const tenantsPages = usePages("tenants-for-user", (cursor, signal) =>
    api.listTenants(cursor, signal),
  );
  const memberships = user.tenants ?? [];
  const memberSlugs = new Set(memberships.map((m) => m.slug));
  const available = (tenantsPages.items ?? []).filter((t) => !memberSlugs.has(t.slug));

  const [selectedSlug, setSelectedSlug] = useState("");
  const [role, setRole] = useState<TenantRole>("tenant_viewer");
  const [missingSlug, setMissingSlug] = useState(false);

  const addMember = useAction(async (slug: string, nextRole: TenantRole) => {
    await api.setTenantMember(slug, user.username, nextRole, null);
    setSelectedSlug("");
    notify(
      <>
        <Data value={user.username} /> added to tenant <code>{slug}</code> as {nextRole}.
      </>,
    );
    onChanged();
  });

  const changeRole = useAction(async (slug: string, nextRole: TenantRole) => {
    const current = await api.getTenantMember(slug, user.username);
    await api.setTenantMember(slug, user.username, nextRole, current);
    notify(
      <>
        Role of <Data value={user.username} /> in tenant <code>{slug}</code> changed to {nextRole}.
      </>,
    );
    onChanged();
  });

  const removeMember = useAction(async (slug: string) => {
    const current = await api.getTenantMember(slug, user.username);
    await api.deleteTenantMember(slug, current);
    notify(
      <>
        <Data value={user.username} /> removed from tenant <code>{slug}</code>.
      </>,
    );
    onChanged();
  });

  const memberConflict = currentTenantMember(
    addMember.error ?? changeRole.error ?? removeMember.error,
  );

  return (
    <section aria-labelledby="user-tenants">
      <h2 id="user-tenants">Tenants</h2>
      {memberships.length === 0 ? (
        <p>This account does not belong to any tenant yet.</p>
      ) : (
        <Table label="Tenant memberships" columns={["Tenant", "Name", "Role", "Actions"]}>
          {memberships.map((m) => (
            <Row key={m.slug}>
              <HeaderCell className="code">
                <Link to={tenantPath(m.slug)}>{m.slug}</Link>
              </HeaderCell>
              <Cell label="Name">
                <Data value={m.name} />
              </Cell>
              <Cell label="Role">
                <Badge tone="info">{m.role}</Badge>{" "}
                <SelectField
                  label={`Tenant role in ${m.slug}`}
                  value={m.role}
                  disabled={changeRole.pending || removeMember.pending}
                  options={tenantRoleOptions}
                  onChange={(value) => {
                    changeRole.run(m.slug, value as TenantRole);
                  }}
                />
              </Cell>
              <Cell className="cell-actions">
                <Button
                  small
                  aria-label={`Remove from tenant ${m.slug}`}
                  onPress={() => {
                    removeMember.run(m.slug);
                  }}
                >
                  Remove
                </Button>
              </Cell>
            </Row>
          ))}
        </Table>
      )}
      <ChangeError
        title="Could not update tenant membership"
        change={
          addMember.error !== undefined
            ? addMember
            : changeRole.error !== undefined
              ? changeRole
              : removeMember
        }
        advice="Read the account again before retrying."
        onRead={() => {
          addMember.settle();
          changeRole.settle();
          removeMember.settle();
          onChanged();
        }}
      >
        {memberConflict !== undefined && (
          <p>
            Current role on the server in <code>{memberConflict.tenant}</code>:{" "}
            <strong>{memberConflict.role}</strong>.
          </p>
        )}
      </ChangeError>
      {available.length > 0 && (
        <form
          noValidate
          className="inline-form"
          onSubmit={(e) => {
            e.preventDefault();
            const target = selectedSlug.trim();
            setMissingSlug(target === "");
            if (target !== "") addMember.run(target, role);
          }}
        >
          <SelectField
            label="Add to tenant"
            value={selectedSlug}
            options={[
              { value: "", label: "Select a tenant…" },
              ...available.map((t) => ({ value: t.slug, label: `${t.slug} — ${plain(t.name)}` })),
            ]}
            onChange={(value) => {
              setSelectedSlug(value);
              if (missingSlug) setMissingSlug(false);
            }}
            error={missingSlug ? "Choose a tenant." : undefined}
          />
          <SelectField
            label="Tenant role"
            value={role}
            options={tenantRoleOptions}
            onChange={(value) => {
              setRole(value as TenantRole);
            }}
          />
          <Button type="submit" isPending={addMember.pending}>
            Add to tenant
          </Button>
        </form>
      )}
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
