import { useState, type ReactNode } from "react";
import { useAction } from "../hooks/useAction";
import { raw, type AnyText } from "../untrusted";
import { ChangeError } from "./Async";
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
  /** Whether the account may still do it: its role may change while this is open. */
  allowed?: boolean;
  onConfirm: () => Promise<void>;
  onClose: () => void;
  /** Reads again what the question is about: after an attempt that failed, the page may be old. */
  onRead: () => void;
  children: ReactNode;
}

export function ConfirmDialog({
  title,
  action,
  failure,
  typed,
  look = "danger",
  allowed = true,
  onConfirm,
  onClose,
  onRead,
  children,
}: ConfirmDialogProps) {
  const [text, setText] = useState("");
  const [mismatch, setMismatch] = useState(false);
  const confirm = useAction(onConfirm);
  const close = () => {
    onClose();
    if (confirm.error !== undefined) onRead();
  };
  return (
    <Dialog title={title} onClose={close}>
      <form
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          const wrong = typed !== undefined && ![text, text.trim()].map(raw).includes(raw(typed));
          setMismatch(wrong);
          if (allowed && !wrong) confirm.run();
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
        <ChangeError
          title={failure}
          change={confirm}
          advice="Close this to see what is there now, or try again: if it was already done, the server refuses to do it twice."
          found="Close this to see what is there now."
        />
        <div className="dialog-actions">
          <Button onPress={close}>{confirm.unsure ? "Close" : "Cancel"}</Button>
          {allowed && (
            <Button type="submit" look={look} isPending={confirm.pending}>
              {action}
            </Button>
          )}
        </div>
      </form>
    </Dialog>
  );
}
