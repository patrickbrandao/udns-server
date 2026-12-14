import { useState } from "react";
import { Link, Navigate, useLocation, useNavigate } from "react-router";
import { api, fieldError } from "../api/client";
import { useAction } from "../hooks/useAction";
import { destination } from "../layout/destination";
import { Page } from "../layout/Page";
import { SessionExpired } from "../layout/SessionExpired";
import { useSession } from "../session/context";
import { AccountName } from "../ui/AccountName";
import { ChangeError, Loading } from "../ui/Async";
import { Button } from "../ui/Button";
import { Notice } from "../ui/Notice";
import { TextField } from "../ui/fields";
import { useNotify } from "../ui/notifications";
import { useUnsaved } from "../ui/unsaved";

/** Password change: required on the first access, and open to anybody signed in. */
export function PasswordPage() {
  const { account, expired, setAccount } = useSession();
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
    const next = await api.changePassword({
      current_password: current,
      new_password: password,
    });
    setAccount(next);
    notify("Password changed. Your other sessions have ended.");
    forget();
    await navigate(destination(location.state, "password"), { replace: true });
  });

  if (account === undefined) {
    return (
      <main id="main" tabIndex={-1} className="site-main site-main-narrow">
        <Loading what="your account" />
      </main>
    );
  }
  if (account === null) return <Navigate to="/login" replace state={{ from: "/password" }} />;

  const known = ["current_password", "new_password"].some(
    (f) => fieldError(change.error, f) !== undefined,
  );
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
          <AccountName username={account.username} />
          <TextField
            data-autofocus
            label="Current password"
            type="password"
            autoComplete="current-password"
            required
            value={current}
            onChange={setCurrent}
            error={problems.current ?? fieldError(change.error, "current_password")}
          />
          <TextField
            label="New password"
            type="password"
            autoComplete="new-password"
            required
            hint="From 12 to 128 characters, without your user name. A long phrase works well."
            value={password}
            onChange={setPassword}
            error={problems.password ?? fieldError(change.error, "new_password")}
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
          <ChangeError
            title="Could not change the password"
            change={change}
            known={known}
            advice={
              <>
                Try again: if the server says that the current password is wrong, the new one may be
                already in use. To know it, <Link to="/sign-out">sign in again</Link> with the new
                one.
              </>
            }
          />
          <div className="row">
            <Button type="submit" look="primary" isPending={change.pending}>
              Change password
            </Button>
            {!account.must_change_password && <Link to="/account">Cancel</Link>}
          </div>
        </form>
      </Page>
      {expired && <SessionExpired account={account} />}
    </main>
  );
}
