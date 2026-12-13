import { useState } from "react";
import { Link, Navigate, useLocation, useNavigate } from "react-router";
import { api, fieldError } from "../api/client";
import { useAction } from "../hooks/useAction";
import { destination } from "../layout/destination";
import { Page } from "../layout/Page";
import { useSession } from "../session/context";
import { ActionError, Loading } from "../ui/Async";
import { Button } from "../ui/Button";
import { Notice } from "../ui/Notice";
import { TextField } from "../ui/fields";
import { useNotify } from "../ui/notifications";
import { useUnsaved } from "../ui/unsaved";
import { raw } from "../untrusted";

/** Password change: required on the first access, and open to anybody signed in. */
export function PasswordPage() {
  const { account, setAccount } = useSession();
  const location = useLocation();
  const navigate = useNavigate();
  const notify = useNotify();
  const [current, setCurrent] = useState("");
  const [password, setPassword] = useState("");
  const [repeat, setRepeat] = useState("");
  const [problems, setProblems] = useState<{
    current?: string;
    password?: string;
    repeat?: string;
  }>({});
  const typed = current !== "" || password !== "" || repeat !== "";
  const { forget } = useUnsaved(typed ? "The new password" : undefined);
  const change = useAction(async () => {
    const next = await api.changePassword(current, password);
    setAccount(next);
    notify("Password changed. Your other sessions have ended.");
    forget();
    await navigate(destination(location.state), { replace: true });
  });

  if (account === undefined) {
    return (
      <main id="main" tabIndex={-1} className="site-main site-main-narrow">
        <Loading what="your account" />
      </main>
    );
  }
  if (account === null) return <Navigate to="/login" replace state={{ from: "/password" }} />;

  const known = ["current", "password"].some((f) => fieldError(change.error, f) !== undefined);
  return (
    <main id="main" tabIndex={-1} className="site-main site-main-narrow">
      <Page title="Change password">
        {account.must_change_password && (
          <Notice tone="info" title="Choose your own password">
            <p>The one you used was set by an administrator. You can continue after changing it.</p>
          </Notice>
        )}
        <form
          className="stack"
          noValidate
          onSubmit={(e) => {
            e.preventDefault();
            const found: typeof problems = {};
            if (current === "") found.current = "Enter the password you use now.";
            if (password.length < 12 || password.length > 128) {
              found.password = "A password has from 12 to 128 characters.";
            }
            if (repeat !== password) found.repeat = "It is different from the new password.";
            setProblems(found);
            change.clear();
            if (Object.keys(found).length === 0) change.run();
          }}
        >
          {/* Lets password managers know which account this is. */}
          <input
            type="text"
            name="username"
            autoComplete="username"
            value={raw(account.username)}
            readOnly
            hidden
          />
          <TextField
            data-autofocus
            label="Current password"
            type="password"
            autoComplete="current-password"
            required
            value={current}
            onChange={setCurrent}
            error={problems.current ?? fieldError(change.error, "current")}
          />
          <TextField
            label="New password"
            type="password"
            autoComplete="new-password"
            required
            hint="From 12 to 128 characters, without your user name. A long phrase works well."
            value={password}
            onChange={setPassword}
            error={problems.password ?? fieldError(change.error, "password")}
          />
          <TextField
            label="Repeat the new password"
            type="password"
            autoComplete="new-password"
            required
            value={repeat}
            onChange={setRepeat}
            error={problems.repeat}
          />
          {!known && <ActionError title="Could not change the password" error={change.error} />}
          <div className="row">
            <Button type="submit" look="primary" isPending={change.pending}>
              Change password
            </Button>
            {!account.must_change_password && <Link to="/account">Cancel</Link>}
          </div>
        </form>
      </Page>
    </main>
  );
}
