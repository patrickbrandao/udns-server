import { useEffect, useId, useState } from "react";
import { api, ApiError, fieldError, mayBeDone } from "../../api/client";
import { isProblem } from "../../api/problem";
import type {
  Denial,
  Dnssec,
  DnssecExportFormat,
  DnssecKeyExportResponse,
  DnssecKeyImportRequest,
  DnssecPrivateStatus,
  DnssecState,
  TsigPrivateStatus,
} from "../../api/types";
import { useAction } from "../../hooks/useAction";
import { useAccount, useSession } from "../../session/context";
import { ActionError, ChangeError } from "../../ui/Async";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { CopyButton } from "../../ui/CopyButton";
import { Data } from "../../ui/Data";
import { Dialog } from "../../ui/Dialog";
import { DownloadButton } from "../../ui/DownloadButton";
import { Checkbox, Radios, SelectField, TextAreaField, TextField } from "../../ui/fields";
import { Notice } from "../../ui/Notice";
import { ReauthDialog } from "../../ui/ReauthDialog";
import { useUnsaved } from "../../ui/unsaved";
import type { Untrusted } from "../../untrusted";

export const dnssecAlgorithmLabels: Record<number, string> = {
  8: "RSA/SHA-256",
  10: "RSA/SHA-512",
  13: "ECDSA P-256/SHA-256",
  14: "ECDSA P-384/SHA-384",
  15: "Ed25519",
  16: "Ed448",
};

const importAlgorithmOptions = [
  { value: "auto", label: "Auto-detect (ECDSA / EdDSA / BIND)" },
  { value: "13", label: "13 — ECDSA P-256 / SHA-256" },
  { value: "14", label: "14 — ECDSA P-384 / SHA-384" },
  { value: "15", label: "15 — Ed25519" },
  { value: "16", label: "16 — Ed448" },
  { value: "8", label: "8 — RSA / SHA-256 (required for RSA PEM)" },
  { value: "10", label: "10 — RSA / SHA-512 (required for RSA PEM)" },
];

const importDenialOptions = [
  { value: "nsec3", label: "NSEC3", hint: "Default. Harder to enumerate zone names." },
  { value: "nsec", label: "NSEC", hint: "Smaller responses. Recommended for ip6.arpa." },
] as const;

const exportFormatOptions = [
  { value: "pkcs8_pem", label: "Unencrypted PKCS#8 PEM (default)" },
  {
    value: "pkcs8_encrypted_pem",
    label: "Encrypted PKCS#8 PEM (optional passphrase >= 12 chars)",
  },
  { value: "bind_private", label: "BIND v1.3 (.private + .key pair)" },
] as const;

const encryptedOnlyFormatOptions = [
  {
    value: "pkcs8_encrypted_pem",
    label: "Encrypted PKCS#8 PEM (required by server policy, passphrase >= 12 chars)",
  },
] as const;

/** Status badge for private key material availability on this server. */
export function PrivateStatusBadge({
  status,
}: {
  status?: DnssecPrivateStatus | TsigPrivateStatus | undefined;
}) {
  const effective = status ?? "present";
  if (effective === "present") return <Badge tone="ok">Present</Badge>;
  if (effective === "missing") return <Badge tone="warning">Missing</Badge>;
  return <Badge tone="danger">Lost</Badge>;
}

interface DnssecImportDialogProps {
  zone: Untrusted;
  dnssecVersion: string;
  dnssecState: DnssecState;
  onImported: (next: Dnssec) => void;
  onClose: () => void;
  onRead: () => void;
}

/** Modal for importing an existing DNSSEC private key in PEM or BIND v1.3 format (specs/020). */
export function DnssecImportDialog({
  zone,
  dnssecVersion,
  dnssecState,
  onImported,
  onClose,
  onRead,
}: DnssecImportDialogProps) {
  const fileId = useId();
  const [privateKey, setPrivateKey] = useState("");
  const [publicKey, setPublicKey] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [algorithm, setAlgorithm] = useState("auto");
  const [mode, setMode] = useState<"import" | "roll_import">(
    dnssecState === "active" ? "roll_import" : "import",
  );
  const [dsPublished, setDsPublished] = useState(false);
  const [denial, setDenial] = useState<Denial>("nsec3");
  const [localError, setLocalError] = useState<string>();

  const wipeSecrets = () => {
    setPrivateKey("");
    setPublicKey("");
    setPassphrase("");
  };

  useEffect(() => {
    return () => {
      setPrivateKey("");
      setPublicKey("");
      setPassphrase("");
    };
  }, []);

  const dirty = privateKey !== "" || publicKey !== "";
  const { guard } = useUnsaved(dirty ? "The DNSSEC key import form" : undefined);
  const close = () => {
    guard(() => {
      wipeSecrets();
      onClose();
    });
  };

  const submit = useAction(async (payload: DnssecKeyImportRequest) => {
    try {
      const next = await api.importDnssecKey(zone, dnssecVersion, payload);
      wipeSecrets();
      onImported(next);
    } catch (error) {
      if (mayBeDone(error)) onRead();
      throw error;
    }
  });

  const problem = (field: string) => fieldError(submit.error, field);
  const known = [
    "private_key",
    "public_key",
    "passphrase",
    "algorithm",
    "mode",
    "denial",
    "ds_already_published",
  ].some((f) => problem(f) !== undefined);

  return (
    <Dialog
      title={
        <>
          Import DNSSEC key for <Data value={zone} />
        </>
      }
      wide
      onClose={close}
    >
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          const trimmedKey = privateKey.trim();
          if (trimmedKey === "") {
            setLocalError("Paste or load a PEM or BIND v1.3 private key.");
            return;
          }
          setLocalError(undefined);
          const trimmedPub = publicKey.trim();
          const pass = passphrase;
          setPassphrase("");
          const body: DnssecKeyImportRequest = {
            private_key: trimmedKey,
            mode,
            ...(trimmedPub !== "" ? { public_key: trimmedPub } : {}),
            ...(pass !== "" ? { passphrase: pass } : {}),
            ...(algorithm !== "auto"
              ? { algorithm: Number(algorithm) as 8 | 10 | 13 | 14 | 15 | 16 }
              : {}),
            ...(mode === "import" ? { ds_already_published: dsPublished, denial } : {}),
          };
          submit.run(body);
        }}
      >
        <p>
          Import an existing CSK private key in PEM (PKCS#8, encrypted PKCS#8, SEC1, PKCS#1) or BIND
          v1.3 <code>.private</code> format. The key is encrypted at rest under this node&apos;s{" "}
          <code>master.key</code>.
        </p>
        <div className="field">
          <label htmlFor={fileId}>Load private key file (optional)</label>
          <input
            id={fileId}
            type="file"
            className="input"
            accept=".pem,.key,.private,.txt"
            onChange={(e) => {
              const file = e.currentTarget.files?.[0];
              if (file === undefined) return;
              void file.text().then((content) => {
                setPrivateKey(content);
                setLocalError(undefined);
              });
            }}
          />
        </div>
        <TextAreaField
          autoFocus
          label="Private key (PEM or BIND v1.3)"
          rows={5}
          value={privateKey}
          onChange={(value) => {
            setPrivateKey(value);
            if (localError !== undefined) setLocalError(undefined);
          }}
          error={localError ?? problem("private_key")}
        />
        <TextField
          label="Passphrase (optional)"
          type="password"
          autoComplete="off"
          hint="Only required when importing a PBES2 encrypted PKCS#8 PEM private key."
          value={passphrase}
          onChange={setPassphrase}
          error={problem("passphrase")}
        />
        <TextAreaField
          label="Public key / DNSKEY (optional)"
          rows={2}
          hint="Optional BIND .key line or DNSKEY RDATA to cross-check against the private key."
          value={publicKey}
          onChange={setPublicKey}
          error={problem("public_key")}
        />
        <SelectField
          label="Algorithm"
          value={algorithm}
          options={importAlgorithmOptions}
          onChange={setAlgorithm}
          error={problem("algorithm")}
        />
        <Radios
          legend="Import mode"
          value={mode}
          options={[
            {
              value: "import",
              label: "Initial zone migration (import)",
              hint: "Requires the zone to be unsigned.",
              disabled: dnssecState !== "unsigned",
            },
            {
              value: "roll_import",
              label: "Start rollover with imported key (roll_import)",
              hint: "Requires DNSSEC to be active.",
              disabled: dnssecState !== "active",
            },
          ]}
          onChange={(value) => {
            setMode(value as "import" | "roll_import");
          }}
        />
        {mode === "import" && (
          <>
            <Checkbox
              label="DS is already published at the registrar"
              hint="Enters active state immediately for zero-downtime migration from another authoritative DNS server."
              checked={dsPublished}
              onChange={setDsPublished}
              error={problem("ds_already_published")}
            />
            <Radios
              legend="Proof that a name does not exist"
              value={denial}
              options={importDenialOptions}
              onChange={(value) => {
                setDenial(value as Denial);
              }}
            />
          </>
        )}
        <ChangeError
          title="Could not import DNSSEC key"
          change={submit}
          known={known}
          advice="Read what is there now to check whether the key was imported."
          onRead={onRead}
        />
        <div className="dialog-actions">
          <Button onPress={close}>Cancel</Button>
          <Button type="submit" look="primary" isPending={submit.pending}>
            Import key
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

interface DnssecExportDialogProps {
  zone: Untrusted;
  keyId: string;
  keyTag: number;
  onClose: () => void;
}

/** Policy-aware modal for controlled export of a DNSSEC private key (specs/020, specs/025 §8). */
export function DnssecExportDialog({ zone, keyId, keyTag, onClose }: DnssecExportDialogProps) {
  const account = useAccount();
  const { isRecentlyReauthenticated, clearReauthenticated } = useSession();
  const requireReauth = Boolean(account.policy?.require_reauth_for_download);
  const requireEncrypted = Boolean(account.policy?.require_encrypted_export);
  const [needsReauth, setNeedsReauth] = useState(
    () => requireReauth && !isRecentlyReauthenticated(),
  );
  const [format, setFormat] = useState<DnssecExportFormat>(() =>
    requireEncrypted ? "pkcs8_encrypted_pem" : "pkcs8_pem",
  );
  const [passphrase, setPassphrase] = useState("");
  const [confirmPassphrase, setConfirmPassphrase] = useState("");
  const [localError, setLocalError] = useState<string>();
  const [exported, setExported] = useState<DnssecKeyExportResponse>();

  useEffect(() => {
    return () => {
      setPassphrase("");
      setConfirmPassphrase("");
      setExported(undefined);
    };
  }, []);

  const handleClose = () => {
    setPassphrase("");
    setConfirmPassphrase("");
    setExported(undefined);
    onClose();
  };

  const runExport = useAction(async (req: { format: DnssecExportFormat; passphrase?: string }) => {
    try {
      const result = await api.exportDnssecKey(zone, keyId, {
        format: req.format,
        ...(req.passphrase !== undefined ? { passphrase: req.passphrase } : {}),
      });
      setExported(result);
    } catch (error) {
      if (error instanceof ApiError && isProblem(error.problem, "reauth_required")) {
        clearReauthenticated();
        setNeedsReauth(true);
        return;
      }
      throw error;
    }
  });

  if (needsReauth) {
    return (
      <ReauthDialog
        reason="Exporting a DNSSEC private key requires confirming your current password."
        onAuthenticated={() => {
          setNeedsReauth(false);
        }}
        onClose={handleClose}
      />
    );
  }

  const problem = (field: string) => fieldError(runExport.error, field);

  return (
    <Dialog
      title={
        <>
          Export DNSSEC private key {String(keyTag)} (<Data value={zone} />)
        </>
      }
      wide={exported !== undefined}
      blocking={exported !== undefined}
      onClose={handleClose}
    >
      {exported === undefined ? (
        <form
          noValidate
          className="stack"
          onSubmit={(e) => {
            e.preventDefault();
            const pass = passphrase;
            const confirmPass = confirmPassphrase;
            setPassphrase("");
            setConfirmPassphrase("");
            if (format === "pkcs8_encrypted_pem") {
              if (pass.length < 12) {
                setLocalError("Enter a passphrase of at least 12 characters.");
                return;
              }
              if (pass !== confirmPass) {
                setLocalError("The passphrases do not match.");
                return;
              }
            }
            setLocalError(undefined);
            runExport.run({
              format,
              ...(format === "pkcs8_encrypted_pem" ? { passphrase: pass } : {}),
            });
          }}
        >
          <SelectField
            label="Export format"
            value={format}
            options={requireEncrypted ? encryptedOnlyFormatOptions : exportFormatOptions}
            onChange={(value) => {
              setFormat(value as DnssecExportFormat);
              setLocalError(undefined);
            }}
            error={problem("format")}
          />
          {format === "pkcs8_encrypted_pem" ? (
            <>
              <TextField
                autoFocus
                label="Encryption passphrase"
                type="password"
                autoComplete="new-password"
                hint="Minimum 12 characters. Required to encrypt the exported PKCS#8 PEM."
                value={passphrase}
                onChange={(value) => {
                  setPassphrase(value);
                  if (localError !== undefined) setLocalError(undefined);
                }}
                error={localError ?? problem("passphrase")}
              />
              <TextField
                label="Repeat encryption passphrase"
                type="password"
                autoComplete="new-password"
                value={confirmPassphrase}
                onChange={(value) => {
                  setConfirmPassphrase(value);
                  if (localError !== undefined) setLocalError(undefined);
                }}
              />
            </>
          ) : (
            <Notice tone="warning" title="Unencrypted private key">
              <p>
                This format exports raw private key material without passphrase protection. Store it
                securely and erase temporary copies.
              </p>
            </Notice>
          )}
          {problem("passphrase") === undefined && problem("format") === undefined && (
            <ActionError title="Could not export DNSSEC private key" error={runExport.error} />
          )}
          <div className="dialog-actions">
            <Button onPress={handleClose}>Cancel</Button>
            <Button type="submit" look="primary" isPending={runExport.pending}>
              Export private key
            </Button>
          </div>
        </form>
      ) : (
        <div className="stack">
          <Notice tone="warning" title="Copy or download this private key now">
            <p>
              This export has been recorded in the security audit log. Closing this dialog clears
              the key material from memory.
            </p>
          </Notice>
          <div className="stack-tight">
            <p className="field-hint">
              Private key ({exported.format}, base filename <code>{exported.filename_base}</code>)
            </p>
            <pre className="pem-box">
              <code>
                <Data value={exported.private_key} />
              </code>
            </pre>
            <div className="row">
              <CopyButton what="DNSSEC private key" text={exported.private_key} />
              <DownloadButton
                what="DNSSEC private key"
                filename={
                  exported.format === "bind_private"
                    ? `${exported.filename_base}.private`
                    : `${exported.filename_base}.pem`
                }
                text={exported.private_key}
              />
            </div>
          </div>
          {exported.public_key !== null && (
            <div className="stack-tight">
              <p className="field-hint">
                Public DNSKEY file (<code>{exported.filename_base}.key</code>)
              </p>
              <pre className="pem-box">
                <code>
                  <Data value={exported.public_key} />
                </code>
              </pre>
              <div className="row">
                <CopyButton what="BIND public key" text={exported.public_key} />
                <DownloadButton
                  what="BIND public key"
                  filename={`${exported.filename_base}.key`}
                  text={exported.public_key}
                />
              </div>
            </div>
          )}
          <div className="dialog-actions">
            <Button look="primary" onPress={handleClose}>
              I have saved it
            </Button>
          </div>
        </div>
      )}
    </Dialog>
  );
}
