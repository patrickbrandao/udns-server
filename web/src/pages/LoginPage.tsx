import { useState } from "react";
import { Navigate, useLocation } from "react-router";
import { api, errorMessage } from "../api/client";
import { simulated } from "../api/transport";
import { useAction } from "../hooks/useAction";
import { Page } from "../layout/Page";
import { AccountHint } from "../mock/AccountHint";
import { useSession } from "../session/context";
import { LoadError } from "../ui/Async";
import { Button } from "../ui/Button";
import { Notice } from "../ui/Notice";
import { TextField } from "../ui/fields";

/** Address asked for before the sign-in, kept by the router and never read from the URL. */
function destination(state: unknown): string {
  const from = (state as { from?: unknown } | null)?.from;
  return typeof from === "string" ? from : "/zones";
}

export function LoginPage() {
  const { account, error, retry, setAccount } = useSession();
  const location = useLocation();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [missing, setMissing] = useState(false);
  const signIn = useAction(async () => {
    setAccount(await api.login(username, password));
  });

  if (account) {
    return (
      <Navigate
        to={account.must_change_password ? "/password" : destination(location.state)}
        replace
        state={location.state as unknown}
      />
    );
  }
  return (
    <main id="main" tabIndex={-1} className="site-main site-main-narrow">
      <Page title="Sign in">
        {error !== undefined && <LoadError what="your account" error={error} onRetry={retry} />}
        <form
          className="stack"
          noValidate
          onSubmit={(e) => {
            e.preventDefault();
            const empty = username.trim() === "" || password === "";
            setMissing(empty);
            if (!empty) signIn.run();
          }}
        >
          <TextField
            data-autofocus
            label="User name"
            name="username"
            autoComplete="username"
            autoCapitalize="none"
            spellCheck={false}
            required
            value={username}
            onChange={setUsername}
          />
          <TextField
            label="Password"
            name="password"
            type="password"
            autoComplete="current-password"
            required
            value={password}
            onChange={setPassword}
          />
          {missing && (
            <Notice tone="danger" alert>
              <p>Enter the user name and the password.</p>
            </Notice>
          )}
          {!missing && signIn.error !== undefined && (
            <Notice tone="danger" alert title="Could not sign in">
              <p>{errorMessage(signIn.error)}</p>
            </Notice>
          )}
          <div>
            <Button type="submit" look="primary" isPending={signIn.pending}>
              Sign in
            </Button>
          </div>
        </form>
        <p className="muted">
          Accounts are created by an administrator. If you lost your password, ask one to reset it.
        </p>
        {simulated && <AccountHint />}
      </Page>
    </main>
  );
}
