import { useState } from "react";
import { exact, type AnyText } from "../untrusted";
import { Button } from "./Button";
import { useNotify } from "./notifications";

/** Copies a text exactly as it is. `what` completes the accessible name: "Copy digest". */
export function CopyButton({ what, text }: { what: string; text: AnyText }) {
  const notify = useNotify();
  const [failed, setFailed] = useState(false);
  return (
    <>
      <Button
        small
        aria-label={`Copy ${what}`}
        onPress={() => {
          // Without HTTPS the browser offers no clipboard.
          const clipboard = navigator.clipboard as Clipboard | undefined;
          (clipboard?.writeText(exact(text)) ?? Promise.reject(new Error("no clipboard"))).then(
            () => {
              setFailed(false);
              notify(`Copied: ${what}.`);
            },
            () => {
              setFailed(true);
            },
          );
        }}
      >
        Copy
      </Button>
      {failed && <span role="alert">Select the text and copy it by hand.</span>}
    </>
  );
}
