import { Button } from "./Button";
import { CopyButton } from "./CopyButton";
import { Dialog } from "./Dialog";
import { Notice } from "./Notice";

interface SecretDialogProps {
  title: string;
  /** "token" or "secret". */
  what: string;
  value: string;
  onClose: () => void;
}

/** Shows a token or a key the only time the server reveals it. */
export function SecretDialog({ title, what, value, onClose }: SecretDialogProps) {
  return (
    <Dialog title={title} onClose={onClose} blocking>
      <Notice tone="warning" title={`Copy the ${what} now`}>
        <p>It is shown only this time. If you lose it, create another one and revoke this one.</p>
      </Notice>
      <div className="secret">
        <code>{value}</code>
        <CopyButton what={what} text={value} />
      </div>
      <div className="dialog-actions">
        <Button look="primary" onPress={onClose}>
          I have copied it
        </Button>
      </div>
    </Dialog>
  );
}
