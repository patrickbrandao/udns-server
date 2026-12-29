import { useEffect, useState } from "react";
import { api, ApiError, fieldError } from "../../api/client";
import { isProblem } from "../../api/problem";
import type {
  GeneratedSecretResponse,
  MasterKeyRotateRequest,
  SecretSource,
} from "../../api/types";
import { useAction } from "../../hooks/useAction";
import { useResource } from "../../hooks/useResource";
import { useSession } from "../../session/context";
import { ActionError, ChangeError, ResourceView } from "../../ui/Async";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { CopyButton } from "../../ui/CopyButton";
import { Data } from "../../ui/Data";
import { Dialog } from "../../ui/Dialog";
import { Checkbox, TextField } from "../../ui/fields";
import { Notice } from "../../ui/Notice";
import { useNotify } from "../../ui/notifications";
import { ReauthDialog } from "../../ui/ReauthDialog";
import { Time } from "../../ui/Timestamp";
import { useKeysSummary } from "./context";

const sourceLabels: Record<SecretSource, string> = {
  none: "Not configured",
  config: "Configuration file",
  env: "Environment variable",
  file: "Secret file",
};

/** Global-Admin operational keys inspection, secret generator, and `master.key` rotation (specs/020). */
export function SystemKeysPage() {
  const { reloadSummary } = useKeysSummary();
  const notify = useNotify();
  const resource = useResource("keys/system", (signal) => api.systemKeysStatus(signal));
  const [generated, setGenerated] = useState<GeneratedSecretResponse>();
  const [rotatingMaster, setRotatingMaster] = useState(false);

  const generateSecret = useAction(async () => {
    const result = await api.generateSystemSecret();
    setGenerated(result);
  });

  useEffect(() => {
    return () => {
      setGenerated(undefined);
    };
  }, []);

  return (
    <ResourceView what="the system keys status" resource={resource}>
      {(status) => (
        <div className="stack-wide">
          <Notice tone="info" title="Non-sensitive metadata only">
            <p>
              Operational keys (<code>master.key</code>, <code>backup.key</code>, and{" "}
              <code>sync.group_secret</code>) are never displayed here. Only verifier fingerprints
              and rotation status are shown.
            </p>
          </Notice>

          <div className="key-cards">
            <section className="card stack" aria-labelledby="master-key-heading">
              <div className="row">
                <h2 id="master-key-heading">Database master key</h2>
                <Badge tone="ok">Active</Badge>
              </div>
              <dl className="pairs">
                <div>
                  <dt>Verifier fingerprint</dt>
                  <dd className="code">{status.master_key.fingerprint}</dd>
                </div>
                <div>
                  <dt>Last rotated</dt>
                  <dd>
                    <Time value={status.master_key.rotated_at} />
                  </dd>
                </div>
                <div>
                  <dt>Encrypted secrets</dt>
                  <dd className="number">{status.master_key.encrypted_secrets}</dd>
                </div>
                <div>
                  <dt>Recent backup</dt>
                  <dd>
                    <Badge tone={status.master_key.recent_backup ? "ok" : "warning"}>
                      {status.master_key.recent_backup ? "Within 24 hours" : "No recent backup"}
                    </Badge>
                  </dd>
                </div>
                <div>
                  <dt>Last backup</dt>
                  <dd>
                    {status.master_key.last_backup_at === null ? (
                      "None recorded"
                    ) : (
                      <Time value={status.master_key.last_backup_at} />
                    )}
                  </dd>
                </div>
              </dl>
              <div className="row">
                <Button
                  look="danger"
                  onPress={() => {
                    setRotatingMaster(true);
                  }}
                >
                  Rotate master key
                </Button>
              </div>
            </section>

            <section className="card stack" aria-labelledby="backup-key-heading">
              <div className="row">
                <h2 id="backup-key-heading">Backup encryption key</h2>
                <Badge tone={status.backup_key.configured ? "ok" : "neutral"}>
                  {status.backup_key.configured ? "Configured" : "Not configured"}
                </Badge>
              </div>
              <dl className="pairs">
                <div>
                  <dt>Source</dt>
                  <dd>{sourceLabels[status.backup_key.source]}</dd>
                </div>
                <div>
                  <dt>Verifier fingerprint</dt>
                  <dd className="code">{status.backup_key.fingerprint ?? "None"}</dd>
                </div>
              </dl>
            </section>

            <section className="card stack" aria-labelledby="group-secret-heading">
              <div className="row">
                <h2 id="group-secret-heading">Cluster sync secret</h2>
                <Badge tone={status.group_secret.configured ? "ok" : "neutral"}>
                  {status.group_secret.configured ? "Configured" : "Not configured"}
                </Badge>
                {status.group_secret.has_previous && (
                  <Badge tone="warning">Rotation in progress</Badge>
                )}
              </div>
              <dl className="pairs">
                <div>
                  <dt>Source</dt>
                  <dd>
                    {sourceLabels[status.group_secret.source]}{" "}
                    <span className="muted">
                      ({status.group_secret.writable ? "writable" : "read-only"})
                    </span>
                  </dd>
                </div>
                <div>
                  <dt>Previous secret</dt>
                  <dd>{status.group_secret.has_previous ? "Configured" : "None"}</dd>
                </div>
                <div>
                  <dt>Peers on current</dt>
                  <dd className="number">{status.group_secret.peers_current}</dd>
                </div>
                <div>
                  <dt>Peers on previous</dt>
                  <dd className="number">{status.group_secret.peers_previous}</dd>
                </div>
              </dl>
            </section>
          </div>

          <section className="card stack" aria-labelledby="generate-secret-heading">
            <h2 id="generate-secret-heading">Cryptographic secret generator</h2>
            <p className="muted">
              Generate a fresh 32-byte random secret in hexadecimal and Base64 for use as{" "}
              <code>backup.key</code> or <code>sync.group_secret</code>. Generated values are shown
              once and never stored or logged.
            </p>
            <ActionError title="Could not generate secret" error={generateSecret.error} />
            <div className="row">
              <Button
                look="primary"
                isPending={generateSecret.pending}
                onPress={() => {
                  generateSecret.run();
                }}
              >
                Generate secret
              </Button>
            </div>
          </section>

          {generated !== undefined && (
            <Dialog
              title="Generated 32-byte secret"
              blocking
              onClose={() => {
                setGenerated(undefined);
              }}
            >
              <div className="stack">
                <Notice tone="warning" title="Copy this secret now">
                  <p>
                    This value is shown only once and is never stored or logged by the server. Close
                    this window only after saving it securely.
                  </p>
                </Notice>
                <div className="stack-tight">
                  <p className="field-hint">Hexadecimal ({generated.length_bytes} bytes)</p>
                  <div className="secret">
                    <code>
                      <Data value={generated.hex} />
                    </code>
                    <CopyButton what="hexadecimal secret" text={generated.hex} />
                  </div>
                </div>
                <div className="stack-tight">
                  <p className="field-hint">Base64 ({generated.length_bytes} bytes)</p>
                  <div className="secret">
                    <code>
                      <Data value={generated.base64} />
                    </code>
                    <CopyButton what="Base64 secret" text={generated.base64} />
                  </div>
                </div>
                <div className="dialog-actions">
                  <Button
                    look="primary"
                    onPress={() => {
                      setGenerated(undefined);
                    }}
                  >
                    I have copied it
                  </Button>
                </div>
              </div>
            </Dialog>
          )}

          {rotatingMaster && (
            <RotateMasterKeyDialog
              recentBackup={status.master_key.recent_backup}
              onRotated={(fingerprint) => {
                setRotatingMaster(false);
                resource.reload();
                reloadSummary();
                notify(`Master key rotated (new fingerprint ${fingerprint}).`);
              }}
              onClose={() => {
                setRotatingMaster(false);
              }}
              onRead={resource.reload}
            />
          )}
        </div>
      )}
    </ResourceView>
  );
}

interface RotateMasterKeyDialogProps {
  recentBackup: boolean;
  onRotated: (fingerprint: string) => void;
  onClose: () => void;
  onRead: () => void;
}

function RotateMasterKeyDialog({
  recentBackup,
  onRotated,
  onClose,
  onRead,
}: RotateMasterKeyDialogProps) {
  const { isRecentlyReauthenticated, clearReauthenticated } = useSession();
  const [needsReauth, setNeedsReauth] = useState(() => !isRecentlyReauthenticated());
  const [confirmed, setConfirmed] = useState(false);
  const [force, setForce] = useState(false);
  const [newKeyHex, setNewKeyHex] = useState("");
  const [localError, setLocalError] = useState<string>();

  useEffect(() => {
    return () => {
      setNewKeyHex("");
    };
  }, []);

  const handleClose = () => {
    setNewKeyHex("");
    onClose();
  };

  const rotate = useAction(async (payload: MasterKeyRotateRequest) => {
    try {
      const res = await api.rotateMasterKey(payload);
      onRotated(res.fingerprint);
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
        reason="Rotating the local master.key requires confirming your current password."
        onAuthenticated={() => {
          setNeedsReauth(false);
        }}
        onClose={handleClose}
      />
    );
  }

  const problem = (field: string) => fieldError(rotate.error, field);
  const known = ["confirm", "force", "new_key"].some((f) => problem(f) !== undefined);

  return (
    <Dialog title="Rotate master key" onClose={handleClose}>
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          const trimmedKey = newKeyHex.trim();
          setNewKeyHex("");
          if (!confirmed) {
            setLocalError("Confirm master key rotation before proceeding.");
            return;
          }
          if (trimmedKey !== "" && !/^[0-9a-fA-F]{64}$/.test(trimmedKey)) {
            setLocalError("Replacement master key must be exactly 64 hexadecimal digits.");
            return;
          }
          if (!recentBackup && !force) {
            setLocalError(
              "No recent backup within 24 hours was found. Create a backup first or check Force rotation without recent backup.",
            );
            return;
          }
          setLocalError(undefined);
          rotate.run({
            confirm: true,
            ...(force ? { force: true } : {}),
            ...(trimmedKey !== "" ? { new_key: trimmedKey } : {}),
          });
        }}
      >
        <Notice tone="warning" title="Atomic local re-encryption">
          <p>
            Re-encrypts every secret in this node&apos;s SQLite database and sealed TLS key files
            under a new <code>master.key</code>, fsyncs and atomically replaces the file, and zeroes
            the previous key from memory.
          </p>
        </Notice>
        <TextField
          code
          label="Replacement master key (optional, 64 hex digits)"
          type="password"
          autoComplete="off"
          hint="Leave empty to generate a random 32-byte key on the server."
          value={newKeyHex}
          onChange={(value) => {
            setNewKeyHex(value);
            if (localError !== undefined) setLocalError(undefined);
          }}
          error={problem("new_key")}
        />
        <Checkbox
          label="I understand this atomically re-encrypts all secrets on this node under the new master key"
          checked={confirmed}
          onChange={(checked) => {
            setConfirmed(checked);
            if (localError !== undefined) setLocalError(undefined);
          }}
          error={problem("confirm")}
        />
        {!recentBackup && (
          <>
            <Notice tone="warning" title="No recent backup found">
              <p>
                No backup within the last 24 hours was recorded on this server. Taking a fresh
                backup before rotating <code>master.key</code> is strongly recommended.
              </p>
            </Notice>
            <Checkbox
              label="Force rotation without recent backup"
              checked={force}
              onChange={(checked) => {
                setForce(checked);
                if (localError !== undefined) setLocalError(undefined);
              }}
              error={problem("force")}
            />
          </>
        )}
        {localError !== undefined && (
          <p className="field-error" role="alert">
            {localError}
          </p>
        )}
        <ChangeError
          title="Could not rotate master key"
          change={rotate}
          known={known}
          advice="Read what is there now to check the current master key fingerprint."
          onRead={onRead}
        />
        <div className="dialog-actions">
          <Button onPress={handleClose}>Cancel</Button>
          <Button type="submit" look="danger" isPending={rotate.pending}>
            Rotate master key
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
