import { useState, type ReactNode } from "react";
import { useAction } from "../hooks/useAction";
import { raw, type AnyText } from "../untrusted";
import { ActionError } from "./Async";
import { Button } from "./Button";
import { Data } from "./Data";
import { Dialog } from "./Dialog";
import { TextField } from "./fields";

interface ConfirmDialogProps {
  title: string;
  /** Says what the button does: "Delete zone". */
  action: string;
  /** Title of the error when it does not work: "Could not delete the zone". */
  failure: string;
  /** Text that must be typed before the action, for what cannot be undone. */
  typed?: AnyText;
  look?: "danger" | "primary";
  onConfirm: () => Promise<void>;
  onClose: () => void;
  children: ReactNode;
}

export function ConfirmDialog({
  title,
  action,
  failure,
  typed,
  look = "danger",
  onConfirm,
  onClose,
  children,
}: ConfirmDialogProps) {
  const [text, setText] = useState("");
  const [mismatch, setMismatch] = useState(false);
  const confirm = useAction(onConfirm);
  return (
    <Dialog title={title} onClose={onClose}>
      <form
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          const wrong = typed !== undefined && ![text, text.trim()].map(raw).includes(raw(typed));
          setMismatch(wrong);
          if (!wrong) confirm.run();
        }}
      >
        {children}
        {typed !== undefined && (
          <TextField
            code
            label={
              <>
                Type <Data value={typed} /> to confirm
              </>
            }
            value={text}
            onChange={(value) => {
              setText(value);
              setMismatch(false);
            }}
            error={
              mismatch ? (
                <>
                  Type <Data value={typed} /> exactly to continue.
                </>
              ) : undefined
            }
          />
        )}
        <ActionError title={failure} error={confirm.error} />
        <div className="dialog-actions">
          <Button onPress={onClose}>Cancel</Button>
          <Button type="submit" look={look} isPending={confirm.pending}>
            {action}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
