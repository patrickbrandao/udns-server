import { useEffect, useState } from "react";
import { api, ApiError, fieldError } from "../api/client";
import { isProblem } from "../api/problem";
import { useAction } from "../hooks/useAction";
import { useSession } from "../session/context";
import { ActionError } from "./Async";
import { Button } from "./Button";
import { Dialog } from "./Dialog";
import { TextField } from "./fields";

interface ReauthDialogProps {
  title?: string;
  /** Explains why recent password confirmation is required. */
  reason: string;
  onAuthenticated: (untilIso: string) => void;
  onClose: () => void;
}

/**
 * Confirms the current account password via `POST /session/reauthenticate` before sensitive key
 * operations (private key export, `master.key` rotation; specs/020, D-0071).
 * The password input is cleared immediately upon submit and on close.
 */
export function ReauthDialog({
  title = "Confirm your password",
  reason,
  onAuthenticated,
  onClose,
}: ReauthDialogProps) {
  const { markReauthenticated } = useSession();
  const [password, setPassword] = useState("");
  const [missing, setMissing] = useState(false);

  useEffect(() => {
    return () => {
      setPassword("");
    };
  }, []);

  const confirm = useAction(async (currentPassword: string) => {
    const result = await api.reauthenticate(currentPassword);
    markReauthenticated(result.reauthenticated_until);
    onAuthenticated(result.reauthenticated_until);
  });

  const handleClose = () => {
    setPassword("");
    setMissing(false);
    onClose();
  };

  const wrongPassword =
    confirm.error instanceof ApiError && isProblem(confirm.error.problem, "invalid_credentials");
  const passwordProblem = missing
    ? "Enter your current password."
    : wrongPassword
      ? "The current password is wrong."
      : fieldError(confirm.error, "password");

  return (
    <Dialog title={title} onClose={handleClose}>
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          const current = password;
          setPassword("");
          if (current === "") {
            setMissing(true);
            return;
          }
          setMissing(false);
          confirm.run(current);
        }}
      >
        <p>{reason}</p>
        <TextField
          autoFocus
          label="Current password"
          type="password"
          autoComplete="current-password"
          value={password}
          onChange={(value) => {
            setPassword(value);
            if (missing) setMissing(false);
          }}
          error={passwordProblem}
        />
        {passwordProblem === undefined && (
          <ActionError title="Could not confirm your password" error={confirm.error} />
        )}
        <div className="dialog-actions">
          <Button onPress={handleClose}>Cancel</Button>
          <Button type="submit" look="primary" isPending={confirm.pending}>
            Confirm password
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
