import { useState } from "react";
import { Link, useNavigate } from "react-router";
import { api, fieldError } from "../api/client";
import { useAction } from "../hooks/useAction";
import { usePages } from "../hooks/usePages";
import { Page } from "../layout/Page";
import { ActionError, PagesView } from "../ui/Async";
import { Badge } from "../ui/Badge";
import { Button } from "../ui/Button";
import { Dialog } from "../ui/Dialog";
import { Checkbox, TextField } from "../ui/fields";
import { useNotify } from "../ui/notifications";
import { Cell, HeaderCell, Row, Table } from "../ui/Table";
import { Time } from "../ui/Timestamp";

export function userPath(username: string): string {
  return `/users/${encodeURIComponent(username)}`;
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
              <Row key={user.username}>
                <HeaderCell>
                  <Link to={userPath(user.username)}>{user.username}</Link>
                </HeaderCell>
                <Cell label="Email">{user.email ?? <span className="muted">None</span>}</Cell>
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
  const create = useAction(async () => {
    const user = await api.createUser({
      username,
      email: email.trim() === "" ? null : email.trim(),
      administrator,
      password,
    });
    notify(`Account ${user.username} created.`);
    await navigate(userPath(user.username));
  });
  const problem = (field: string) => fieldError(create.error, field);
  const known = ["username", "password"].some((f) => problem(f) !== undefined);
  return (
    <Dialog title="New account" onClose={onClose}>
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
        <TextField
          label="Temporary password"
          type="password"
          autoComplete="new-password"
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
          <Button onPress={onClose}>Cancel</Button>
          <Button type="submit" look="primary" isPending={create.pending}>
            Create account
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
