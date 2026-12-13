import { useState } from "react";
import { Link, useNavigate } from "react-router";
import { api, fieldError } from "../api/client";
import { useAction } from "../hooks/useAction";
import { usePages } from "../hooks/usePages";
import { Page } from "../layout/Page";
import { ActionError, PagesView } from "../ui/Async";
import { Badge } from "../ui/Badge";
import { Button } from "../ui/Button";
import { Data } from "../ui/Data";
import { Dialog } from "../ui/Dialog";
import { Checkbox, TemporaryPasswordField, TextField } from "../ui/fields";
import { useNotify } from "../ui/notifications";
import { useUnsaved } from "../ui/unsaved";
import { Cell, HeaderCell, Row, Table } from "../ui/Table";
import { Time } from "../ui/Timestamp";
import { addressPart, keyOf, type AnyText } from "../untrusted";

export function userPath(username: AnyText): string {
  return `/users/${addressPart(username)}`;
}

/** Every account of the installation. Only administrators get here. */
export function UsersPage() {
  const pages = usePages("users", (_, signal) => api.users(signal));
  const [creating, setCreating] = useState(false);
  return (
    <Page
      title="Accounts"
      actions={
        <Button
          look="primary"
          onPress={() => {
            setCreating(true);
          }}
        >
          New account
        </Button>
      }
    >
      <PagesView what="accounts" pages={pages} empty={<p>No accounts.</p>}>
        {(users) => (
          <Table label="Accounts" columns={["User name", "Email", "Role", "State", "Last sign-in"]}>
            {users.map((user) => (
              <Row key={keyOf(user.username)}>
                <HeaderCell>
                  <Link to={userPath(user.username)}>
                    <Data value={user.username} />
                  </Link>
                </HeaderCell>
                <Cell label="Email">
                  {user.email === null ? (
                    <span className="muted">None</span>
                  ) : (
                    <Data value={user.email} />
                  )}
                </Cell>
                <Cell label="Role">{user.administrator ? "administrator" : "by zone"}</Cell>
                <Cell label="State">
                  {!user.active ? (
                    <Badge tone="neutral">Deactivated</Badge>
                  ) : user.must_change_password ? (
                    <Badge tone="info">Must change password</Badge>
                  ) : (
                    <Badge tone="ok">Active</Badge>
                  )}
                </Cell>
                <Cell label="Last sign-in">
                  {user.last_login_at === null ? "Never" : <Time value={user.last_login_at} />}
                </Cell>
              </Row>
            ))}
          </Table>
        )}
      </PagesView>
      {creating && (
        <NewUserDialog
          onClose={() => {
            setCreating(false);
          }}
        />
      )}
    </Page>
  );
}

function NewUserDialog({ onClose }: { onClose: () => void }) {
  const navigate = useNavigate();
  const notify = useNotify();
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [administrator, setAdministrator] = useState(false);
  const [password, setPassword] = useState("");
  const typed = username !== "" || email !== "" || password !== "" || administrator;
  const { guard, forget } = useUnsaved(typed ? "The new account" : undefined);
  const close = () => {
    guard(onClose);
  };
  const create = useAction(async () => {
    const user = await api.createUser({
      username,
      email: email.trim() === "" ? null : email.trim(),
      administrator,
      password,
    });
    forget();
    notify(
      <>
        Account <Data value={user.username} /> created.
      </>,
    );
    await navigate(userPath(user.username));
  });
  const problem = (field: string) => fieldError(create.error, field);
  const known = ["username", "password"].some((f) => problem(f) !== undefined);
  return (
    <Dialog title="New account" onClose={close}>
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          create.run();
        }}
      >
        <TextField
          autoFocus
          autoCapitalize="none"
          autoComplete="off"
          spellCheck={false}
          label="User name"
          hint="It cannot change later."
          value={username}
          onChange={setUsername}
          error={problem("username")}
        />
        <TextField
          label="Email"
          type="email"
          autoComplete="off"
          hint="Optional. Only to know whose account it is."
          value={email}
          onChange={setEmail}
        />
        <TemporaryPasswordField
          hint="At least 12 characters. The person must change it on the first sign-in."
          value={password}
          onChange={setPassword}
          error={problem("password")}
        />
        <Checkbox
          label="Administrator"
          hint="Sees and changes every zone, account and server."
          checked={administrator}
          onChange={setAdministrator}
        />
        {!known && <ActionError title="Could not create the account" error={create.error} />}
        <div className="dialog-actions">
          <Button onPress={close}>Cancel</Button>
          <Button type="submit" look="primary" isPending={create.pending}>
            Create account
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
