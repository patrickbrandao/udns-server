import { exact, type AnyText } from "../untrusted";
import { Button } from "./Button";
import { useNotify } from "./notifications";

interface DownloadButtonProps {
  /** Completes the accessible name: "Download DNSSEC private key". */
  what: string;
  filename: string;
  text: AnyText;
  mimeType?: string;
  label?: string;
  small?: boolean;
}

/** Downloads a text payload locally as a file without sending it anywhere. */
export function DownloadButton({
  what,
  filename,
  text,
  mimeType = "text/plain;charset=utf-8",
  label = "Download",
  small = true,
}: DownloadButtonProps) {
  const notify = useNotify();
  return (
    <Button
      small={small}
      aria-label={`Download ${what}`}
      onPress={() => {
        if (typeof URL.createObjectURL !== "function") return;
        const blob = new Blob([exact(text)], { type: mimeType });
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = filename;
        link.rel = "noopener";
        document.body.append(link);
        link.click();
        link.remove();
        window.setTimeout(() => {
          URL.revokeObjectURL(url);
        }, 1000);
        notify(`Downloaded: ${what}.`);
      }}
    >
      {label}
    </Button>
  );
}
