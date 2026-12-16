import { useState } from "react";
import { Navigate, useLocation } from "react-router";
import { api, errorMessage } from "../api/client";
import { useAction } from "../hooks/useAction";
import { destination } from "../layout/destination";
import { useExtras } from "../layout/extras";
import { Page } from "../layout/Page";
import { useSession } from "../session/context";
import { LoadError } from "../ui/Async";
import { Button } from "../ui/Button";
import { Data } from "../ui/Data";
import { Notice } from "../ui/Notice";
import { TextField } from "../ui/fields";

export function LoginPage() {
  const { account, error, retry, setAccount } = useSession();
  const extras = useExtras();
  const location = useLocation();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [missing, setMissing] = useState(false);
  const insecure = !window.isSecureContext;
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
        {insecure && (
          <Notice tone="danger" title="This connection is not encrypted">
            <p>
              Sign-in is refused over HTTP, because the password would cross the network in the
              open. Open this interface over HTTPS.
            </p>
          </Notice>
        )}
        {error !== undefined && <LoadError what="your account" error={error} onRetry={retry} />}
        <form
          className="stack"
          noValidate
          onSubmit={(e) => {
            e.preventDefault();
            if (insecure) return;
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
              <p>
                <Data sentence value={errorMessage(signIn.error)} />
              </p>
            </Notice>
          )}
          <div>
            <Button type="submit" look="primary" isDisabled={insecure} isPending={signIn.pending}>
              Sign in
            </Button>
          </div>
        </form>
        <p className="muted">
          Accounts are created by an administrator. If you lost your password, ask one to reset it.
        </p>
        {extras.signIn}
      </Page>
    </main>
  );
}
