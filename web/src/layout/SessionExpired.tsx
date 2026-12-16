import { useState } from "react";
import { api } from "../api/client";
import type { Account } from "../api/types";
import { useAction } from "../hooks/useAction";
import { useSession } from "../session/context";
import { AccountName } from "../ui/AccountName";
import { ActionError } from "../ui/Async";
import { Button } from "../ui/Button";
import { Data } from "../ui/Data";
import { Dialog } from "../ui/Dialog";
import { Notice } from "../ui/Notice";
import { TextField } from "../ui/fields";
import { useNotify } from "../ui/notifications";
import { useUnsavedRegistry } from "../ui/unsaved";
import { raw } from "../untrusted";

/** Asks for the password again without leaving the page, so that nothing typed is lost. */
export function SessionExpired({ account }: { account: Account }) {
  const { setAccount } = useSession();
  const { guardAll, list } = useUnsavedRegistry();
  const notify = useNotify();
  const [password, setPassword] = useState("");
  const insecure = !window.isSecureContext;
  const signIn = useAction(async () => {
    const next = await api.login(raw(account.username), password);
    // An administrator gave the account another password: until it is changed, the only page is the
    // one that changes it.
    if (next.must_change_password && !account.must_change_password) {
      const lost = list().filter(({ page }) => page !== "/password");
      if (lost.length > 0) notify(`Not saved: ${lost.map(({ what }) => what).join(", ")}.`);
    }
    setAccount(next);
  });
  return (
    <Dialog title="Your session has ended" onClose={() => undefined} blocking layer="session">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (!insecure) signIn.run();
        }}
      >
        {insecure && (
          <Notice tone="danger" title="This connection is not encrypted">
            <p>
              Sign-in is refused over HTTP, because the password would cross the network in the
              open. Open this interface over HTTPS.
            </p>
          </Notice>
        )}
        <p>
          Sessions end after 30 minutes without use, always 24 hours after the sign-in, and when
          another account signs in in this browser. Sign in again as{" "}
          <strong>
            <Data value={account.username} />
          </strong>{" "}
          to continue where you stopped.
        </p>
        <AccountName username={account.username} />
        <TextField
          label="Password"
          type="password"
          autoComplete="current-password"
          required
          autoFocus
          value={password}
          onChange={setPassword}
        />
        <ActionError title="Could not sign in" error={signIn.error} />
        <div className="dialog-actions">
          <Button
            onPress={() => {
              guardAll(() => {
                setAccount(null);
              });
            }}
          >
            Use another account
          </Button>
          <Button type="submit" look="primary" isDisabled={insecure} isPending={signIn.pending}>
            Sign in
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
