import { useState } from "react";
import { api } from "../api/client";
import type { Account } from "../api/types";
import { useAction } from "../hooks/useAction";
import { useSession } from "../session/context";
import { ActionError } from "../ui/Async";
import { Button } from "../ui/Button";
import { Data } from "../ui/Data";
import { Dialog } from "../ui/Dialog";
import { TextField } from "../ui/fields";
import { useUnsavedRegistry } from "../ui/unsaved";
import { raw } from "../untrusted";

/** Asks for the password again without leaving the page, so that nothing typed is lost. */
export function SessionExpired({ account }: { account: Account }) {
  const { setAccount } = useSession();
  const { guardAll } = useUnsavedRegistry();
  const [password, setPassword] = useState("");
  const signIn = useAction(async () => {
    setAccount(await api.login(raw(account.username), password));
  });
  return (
    <Dialog title="Your session has ended" onClose={() => undefined} blocking>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          signIn.run();
        }}
      >
        <p>
          Sessions end after 30 minutes without use, and always 24 hours after the sign-in. Sign in
          again as{" "}
          <strong>
            <Data value={account.username} />
          </strong>{" "}
          to continue where you stopped.
        </p>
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
          <Button type="submit" look="primary" isPending={signIn.pending}>
            Sign in
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
