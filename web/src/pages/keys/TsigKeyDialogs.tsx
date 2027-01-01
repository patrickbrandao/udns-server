import { useEffect, useState } from "react";
import { api, ApiError, currentTsigKey, fieldError, mayBeDone } from "../../api/client";
import { isProblem } from "../../api/problem";
import type {
  CreatedTsigKey,
  NewTsigKey,
  RotatedTsigKey,
  TsigExportFormat,
  TsigKey,
  TsigKeyExportResponse,
  TsigKeyRotateRequest,
  TsigKeyUpdateRequest,
  Zone,
} from "../../api/types";
import { unsureOf, useAction } from "../../hooks/useAction";
import type { Pages } from "../../hooks/usePages";
import { useAccount, useSession } from "../../session/context";
import { ActionError, ChangeError } from "../../ui/Async";
import { Button } from "../../ui/Button";
import { CopyButton } from "../../ui/CopyButton";
import { Data } from "../../ui/Data";
import { Dialog } from "../../ui/Dialog";
import { DownloadButton } from "../../ui/DownloadButton";
import { endOfDay, expiryError, expiryHint } from "../../ui/expiry";
import { Radios, SelectField, TextAreaField, TextField } from "../../ui/fields";
import { Notice } from "../../ui/Notice";
import { OnTheList } from "../../ui/OnTheList";
import { ReauthDialog } from "../../ui/ReauthDialog";
import { useUnsaved } from "../../ui/unsaved";
import { exact, joined, plain, untrusted, type Untrusted } from "../../untrusted";
import {
  parseRuleDrafts,
  RecordRulesEditor,
  rulesToDrafts,
  type RuleDraft,
} from "../RecordRulesEditor";
import { AcmeFields, Reach } from "../zone/TsigKeysPage";

type SecretMode = "generate" | "base64" | "bind_conf";

const secretModeOptions = [
  { value: "generate", label: "Generate random secret (default)" },
  { value: "base64", label: "Import existing Base64 secret" },
  { value: "bind_conf", label: "Import BIND key stanza" },
] as const;

const algorithmOptions = [
  { value: "hmac-sha256", label: "HMAC-SHA-256" },
  { value: "hmac-sha512", label: "HMAC-SHA-512" },
] as const;

function isoToDateInput(iso: string | null): string {
  if (iso === null) return "";
  return iso.slice(0, 10);
}

interface TsigKeyFormDialogProps {
  /** Fixed zone when opened from a zone's TSIG keys page. */
  zone?: Untrusted;
  /** Selectable manageable zones when opened from the global Keys -> TSIG Keys page. */
  zones?: readonly Zone[];
  pages?: Pages<TsigKey>;
  onCreated: (key: CreatedTsigKey, zoneName: Untrusted) => void;
  onClose: () => void;
}

/** Modal to create a TSIG key with a fresh secret or import an existing Base64 / BIND stanza. */
export function TsigKeyFormDialog({
  zone,
  zones,
  pages,
  onCreated,
  onClose,
}: TsigKeyFormDialogProps) {
  const initialZone = zone ?? zones?.[0]?.name ?? untrusted("");
  const [selectedZone, setSelectedZone] = useState<string>(() => exact(initialZone));
  const [secretMode, setSecretMode] = useState<SecretMode>("generate");
  const [name, setName] = useState("");
  const [sent, setSent] = useState("");
  const [algorithm, setAlgorithm] = useState<TsigKey["algorithm"]>("hmac-sha256");
  const [secretInput, setSecretInput] = useState("");
  const [bindConfInput, setBindConfInput] = useState("");
  const [acmeOnly, setAcmeOnly] = useState(true);
  const [acmeName, setAcmeName] = useState("");
  const [ruleDrafts, setRuleDrafts] = useState<RuleDraft[]>([]);
  const [expires, setExpires] = useState("");
  const [badExpiry, setBadExpiry] = useState<string>();
  const [localError, setLocalError] = useState<string>();

  const wipeSecrets = () => {
    setSecretInput("");
    setBindConfInput("");
  };

  useEffect(() => {
    return () => {
      setSecretInput("");
      setBindConfInput("");
    };
  }, []);

  const targetZone: Untrusted = zone ?? untrusted(selectedZone);
  const hasRules = ruleDrafts.some((r) => r.pattern.trim() !== "" || r.types.trim() !== "");
  const typed =
    [name, acmeName, expires, secretInput, bindConfInput].some((text) => text !== "") ||
    ruleDrafts.length > 0;
  const chosen = algorithm !== "hmac-sha256" || !acmeOnly || secretMode !== "generate";
  const { guard } = useUnsaved(typed || chosen ? "The new key" : undefined);
  const close = () => {
    guard(() => {
      wipeSecrets();
      onClose();
    });
  };

  const create = useAction(async (payload: NewTsigKey) => {
    const label = (payload.name ?? "").trim();
    setSent(label);
    const callPromise = api.createTsigKey(targetZone, payload);
    const result = pages ? await unsureOf(callPromise, pages.reload) : await callPromise;
    wipeSecrets();
    onCreated(result, targetZone);
  });

  const problem = (field: string) => fieldError(create.error, field);
  const known = ["name", "acme_name", "expires_at", "secret", "bind_conf", "rules"].some(
    (f) => problem(f) !== undefined,
  );

  return (
    <Dialog
      title="New TSIG key"
      wide={secretMode !== "generate" || ruleDrafts.length > 0}
      onClose={close}
    >
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          const dateProblem = expiryError(expires);
          setBadExpiry(dateProblem);
          setLocalError(undefined);
          if (dateProblem !== undefined) return;
          if (zone === undefined && selectedZone.trim() === "") {
            setLocalError("Choose a zone.");
            return;
          }
          const parsedRules = acmeOnly ? { rules: [] } : parseRuleDrafts(ruleDrafts);
          if (parsedRules.error !== undefined) {
            setLocalError(parsedRules.error);
            return;
          }
          const label = name.trim();
          const below = acmeName.trim();
          const rawSecret = secretInput.trim();
          const rawBind = bindConfInput.trim();
          if (secretMode === "base64" && rawSecret === "") {
            setLocalError("Enter a Base64 TSIG secret to import.");
            return;
          }
          if (secretMode === "bind_conf" && rawBind === "") {
            setLocalError("Paste a BIND key configuration stanza to import.");
            return;
          }
          const body: NewTsigKey = {
            ...(secretMode === "bind_conf"
              ? label !== ""
                ? { name: label }
                : {}
              : { name: label, algorithm }),
            acme_only: acmeOnly,
            acme_name: acmeOnly && below !== "" ? below : null,
            expires_at: endOfDay(expires),
            ...(!acmeOnly && parsedRules.rules.length > 0 ? { rules: parsedRules.rules } : {}),
            ...(secretMode === "base64" ? { secret: rawSecret } : {}),
            ...(secretMode === "bind_conf" ? { bind_conf: rawBind } : {}),
          };
          create.run(body);
        }}
      >
        {zone === undefined && zones !== undefined && (
          <SelectField
            label="Zone"
            value={selectedZone}
            options={zones.map((z) => ({ value: exact(z.name), label: plain(z.name) }))}
            onChange={setSelectedZone}
          />
        )}
        <Radios
          legend="Secret source"
          value={secretMode}
          options={secretModeOptions}
          onChange={(value) => {
            setSecretMode(value as SecretMode);
            wipeSecrets();
            setLocalError(undefined);
          }}
        />
        <TextField
          code
          autoFocus
          label="Name"
          hint={
            secretMode === "bind_conf" ? (
              "Optional when importing a BIND stanza: leave empty to read the key label from the stanza."
            ) : (
              <>
                Small letters, digits and hyphens. For the client, the name of the key is this one
                followed by <Data value={joined`.${targetZone}`} />.
              </>
            )
          }
          value={name}
          onChange={setName}
          error={problem("name")}
        />
        {secretMode !== "bind_conf" && (
          <SelectField
            label="Algorithm"
            value={algorithm}
            options={algorithmOptions}
            onChange={(value) => {
              setAlgorithm(value as TsigKey["algorithm"]);
            }}
          />
        )}
        {secretMode === "base64" && (
          <TextField
            code
            label="Existing secret (Base64)"
            type="password"
            autoComplete="off"
            hint="RFC 8945 minimum: 32 bytes for HMAC-SHA-256, 64 bytes for HMAC-SHA-512."
            value={secretInput}
            onChange={(value) => {
              setSecretInput(value);
              if (localError !== undefined) setLocalError(undefined);
            }}
            error={problem("secret")}
          />
        )}
        {secretMode === "bind_conf" && (
          <TextAreaField
            label="BIND key configuration"
            rows={4}
            placeholder='key "name.example.net." { algorithm hmac-sha256; secret "..."; };'
            value={bindConfInput}
            onChange={(value) => {
              setBindConfInput(value);
              if (localError !== undefined) setLocalError(undefined);
            }}
            error={problem("bind_conf")}
          />
        )}
        {!hasRules && (
          <AcmeFields
            acmeOnly={acmeOnly}
            acmeName={acmeName}
            onAcmeOnly={setAcmeOnly}
            onAcmeName={setAcmeName}
            error={problem("acme_name")}
          />
        )}
        {!acmeOnly && (
          <RecordRulesEditor
            drafts={ruleDrafts}
            onChange={setRuleDrafts}
            legend="Granular DNS UPDATE rules (optional)"
            hint="Restrict updates to matching domain patterns and record types. Leave empty for a full-zone key eligible for zone transfer ACLs."
            error={problem("rules")}
          />
        )}
        <TextField
          label="Expires"
          type="date"
          max="9999-12-31"
          hint={expiryHint}
          value={expires}
          onChange={(value) => {
            setExpires(value);
            if (badExpiry !== undefined) setBadExpiry(undefined);
          }}
          error={badExpiry ?? problem("expires_at")}
        />
        {localError !== undefined && (
          <p className="field-error" role="alert">
            {localError}
          </p>
        )}
        <ChangeError
          title="Could not create the key"
          change={create}
          known={known}
          advice={
            pages ? (
              <OnTheList what="key" name={sent} pages={pages} />
            ) : (
              "Reload the list to check whether the key was created."
            )
          }
          {...(pages ? { onRead: pages.reload } : {})}
        />
        <div className="dialog-actions">
          <Button onPress={close}>Cancel</Button>
          <Button type="submit" look="primary" isPending={create.pending}>
            Create key
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

interface EditTsigScopeDialogProps {
  zone: Untrusted;
  tsigKey: TsigKey;
  onUpdated: (key: TsigKey) => void;
  onClose: () => void;
  onRead: () => void;
}

/** Modal to update scope, rules, and expiration of an existing TSIG key (`PUT`, `If-Match`). */
export function EditTsigScopeDialog({
  zone,
  tsigKey,
  onUpdated,
  onClose,
  onRead,
}: EditTsigScopeDialogProps) {
  const [base, setBase] = useState(tsigKey);
  const [pendingResync, setPendingResync] = useState(false);
  const [acmeOnly, setAcmeOnly] = useState(tsigKey.acme_only);
  const [acmeName, setAcmeName] = useState(() =>
    tsigKey.acme_name === null ? "" : exact(tsigKey.acme_name),
  );
  const [ruleDrafts, setRuleDrafts] = useState<RuleDraft[]>(() => rulesToDrafts(tsigKey.rules));
  const [expires, setExpires] = useState(() => isoToDateInput(tsigKey.expires_at));
  const [badExpiry, setBadExpiry] = useState<string>();
  const [localError, setLocalError] = useState<string>();

  const hasRules = ruleDrafts.some((r) => r.pattern.trim() !== "" || r.types.trim() !== "");

  const save = useAction(async (payload: TsigKeyUpdateRequest) => {
    try {
      const updated = await api.updateTsigKey(zone, base, payload);
      onUpdated(updated);
    } catch (error) {
      if (mayBeDone(error)) onRead();
      throw error;
    }
  });

  const problem = (field: string) => fieldError(save.error, field);
  const known = ["acme_name", "rules", "expires_at"].some((f) => problem(f) !== undefined);
  const conflict = currentTsigKey(save.error);
  if (pendingResync && conflict === undefined && tsigKey.version !== base.version) {
    setPendingResync(false);
    setBase(tsigKey);
  }

  const handleClose = () => {
    if (save.error !== undefined) onRead();
    onClose();
  };

  return (
    <Dialog
      title={
        <>
          Edit scope of <Data value={base.key_name} />
        </>
      }
      wide={ruleDrafts.length > 0}
      onClose={handleClose}
    >
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          const dateProblem = expiryError(expires);
          setBadExpiry(dateProblem);
          setLocalError(undefined);
          if (dateProblem !== undefined) return;
          const parsedRules = acmeOnly ? { rules: [] } : parseRuleDrafts(ruleDrafts);
          if (parsedRules.error !== undefined) {
            setLocalError(parsedRules.error);
            return;
          }
          const below = acmeName.trim();
          const body: TsigKeyUpdateRequest = {
            acme_only: acmeOnly,
            acme_name: acmeOnly && below !== "" ? below : null,
            rules: !acmeOnly && parsedRules.rules.length > 0 ? parsedRules.rules : null,
            expires_at: endOfDay(expires),
          };
          save.run(body);
        }}
      >
        <p className="muted">
          Updating scope keeps the existing TSIG secret unchanged and refreshes the server TSIG
          cache immediately. Only unrestricted, non-expired keys are eligible for zone transfer
          ACLs.
        </p>
        {!hasRules && (
          <AcmeFields
            acmeOnly={acmeOnly}
            acmeName={acmeName}
            onAcmeOnly={setAcmeOnly}
            onAcmeName={setAcmeName}
            error={problem("acme_name")}
          />
        )}
        {!acmeOnly && (
          <RecordRulesEditor
            drafts={ruleDrafts}
            onChange={setRuleDrafts}
            legend="Granular DNS UPDATE rules (optional)"
            hint="Leave empty to allow full-zone updates and zone transfer eligibility."
            error={problem("rules")}
          />
        )}
        <TextField
          label="Expires"
          type="date"
          max="9999-12-31"
          hint={expiryHint}
          value={expires}
          onChange={(value) => {
            setExpires(value);
            if (badExpiry !== undefined) setBadExpiry(undefined);
          }}
          error={badExpiry ?? problem("expires_at")}
        />
        {localError !== undefined && (
          <p className="field-error" role="alert">
            {localError}
          </p>
        )}
        <ChangeError
          title="Could not update the TSIG key"
          change={save}
          known={known}
          advice="Read what is there now to check whether the scope changed."
          onRead={() => {
            if (conflict !== undefined) {
              setBase(conflict);
              setPendingResync(false);
            } else if (tsigKey.version !== base.version) {
              setBase(tsigKey);
              setPendingResync(false);
            } else {
              setPendingResync(true);
            }
            save.settle();
            onRead();
          }}
        >
          {conflict !== undefined && (
            <dl className="facts">
              <div>
                <dt>Current scope</dt>
                <dd>
                  <Reach
                    acmeOnly={conflict.acme_only}
                    acmeName={conflict.acme_name}
                    rules={conflict.rules}
                  />
                </dd>
              </div>
              <div>
                <dt>Current expires</dt>
                <dd>{conflict.expires_at === null ? "Never" : conflict.expires_at.slice(0, 10)}</dd>
              </div>
            </dl>
          )}
        </ChangeError>
        <div className="dialog-actions">
          <Button onPress={handleClose}>Cancel</Button>
          <Button type="submit" look="primary" isPending={save.pending}>
            Save scope
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

interface RotateTsigDialogProps {
  zone: Untrusted;
  tsigKey: TsigKey;
  onRotated: (rotated: RotatedTsigKey) => void;
  onClose: () => void;
  onRead: () => void;
}

/** Modal to atomically rotate a TSIG key secret (`POST /rotate`, `If-Match`). */
export function RotateTsigDialog({
  zone,
  tsigKey,
  onRotated,
  onClose,
  onRead,
}: RotateTsigDialogProps) {
  const [base, setBase] = useState(tsigKey);
  const [pendingResync, setPendingResync] = useState(false);
  const [mode, setMode] = useState<SecretMode>("generate");
  const [secretInput, setSecretInput] = useState("");
  const [bindConfInput, setBindConfInput] = useState("");
  const [localError, setLocalError] = useState<string>();

  const wipeSecrets = () => {
    setSecretInput("");
    setBindConfInput("");
  };

  useEffect(() => {
    return () => {
      setSecretInput("");
      setBindConfInput("");
    };
  }, []);

  const rotate = useAction(async (payload: TsigKeyRotateRequest) => {
    try {
      const result = await api.rotateTsigKey(zone, base, payload);
      wipeSecrets();
      onRotated(result);
    } catch (error) {
      if (mayBeDone(error)) onRead();
      throw error;
    }
  });

  const problem = (field: string) => fieldError(rotate.error, field);
  const known = problem("secret") !== undefined || problem("bind_conf") !== undefined;
  const conflict = currentTsigKey(rotate.error);
  if (pendingResync && conflict === undefined && tsigKey.version !== base.version) {
    setPendingResync(false);
    setBase(tsigKey);
  }

  const handleClose = () => {
    wipeSecrets();
    if (rotate.error !== undefined) onRead();
    onClose();
  };

  return (
    <Dialog
      title={
        <>
          Rotate TSIG key <Data value={base.key_name} />
        </>
      }
      onClose={handleClose}
    >
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          setLocalError(undefined);
          if (mode === "generate") {
            rotate.run({ secret: null });
            return;
          }
          if (mode === "base64") {
            const val = secretInput.trim();
            if (val === "") {
              setLocalError("Enter a Base64 TSIG secret.");
              return;
            }
            setSecretInput("");
            rotate.run({ secret: val });
            return;
          }
          const conf = bindConfInput.trim();
          if (conf === "") {
            setLocalError("Paste a BIND key configuration stanza.");
            return;
          }
          setBindConfInput("");
          rotate.run({ bind_conf: conf });
        }}
      >
        <Notice tone="warning" title="Clients must be updated immediately">
          <p>
            Rotating replaces the secret of{" "}
            <code>
              <Data value={tsigKey.key_name} />
            </code>{" "}
            atomically. Clients still using the old secret will be rejected.
          </p>
        </Notice>
        <Radios
          legend="Replacement secret"
          value={mode}
          options={secretModeOptions}
          onChange={(value) => {
            setMode(value as SecretMode);
            wipeSecrets();
            setLocalError(undefined);
          }}
        />
        {mode === "base64" && (
          <TextField
            autoFocus
            code
            label="New secret (Base64)"
            type="password"
            autoComplete="off"
            hint={`Algorithm ${tsigKey.algorithm}: minimum ${tsigKey.algorithm === "hmac-sha512" ? "64" : "32"} bytes.`}
            value={secretInput}
            onChange={(value) => {
              setSecretInput(value);
              if (localError !== undefined) setLocalError(undefined);
            }}
            error={problem("secret")}
          />
        )}
        {mode === "bind_conf" && (
          <TextAreaField
            autoFocus
            label="New BIND key configuration"
            rows={4}
            value={bindConfInput}
            onChange={(value) => {
              setBindConfInput(value);
              if (localError !== undefined) setLocalError(undefined);
            }}
            error={problem("bind_conf")}
          />
        )}
        {localError !== undefined && (
          <p className="field-error" role="alert">
            {localError}
          </p>
        )}
        <ChangeError
          title="Could not rotate the TSIG key"
          change={rotate}
          known={known}
          advice="Read what is there now. If it was rotated, rotate again to receive a known secret."
          onRead={() => {
            if (conflict !== undefined) {
              setBase(conflict);
              setPendingResync(false);
            } else if (tsigKey.version !== base.version) {
              setBase(tsigKey);
              setPendingResync(false);
            } else {
              setPendingResync(true);
            }
            rotate.settle();
            onRead();
          }}
        />
        <div className="dialog-actions">
          <Button onPress={handleClose}>Cancel</Button>
          <Button type="submit" look="danger" isPending={rotate.pending}>
            Rotate secret
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

interface ExportTsigDialogProps {
  zone: Untrusted;
  tsigKey: TsigKey;
  onClose: () => void;
}

const tsigExportOptions = [
  { value: "base64", label: "Base64 secret" },
  { value: "bind_conf", label: "BIND key configuration stanza" },
] as const;

/** Policy-aware modal to export a TSIG key secret in Base64 or BIND conf format (specs/020, specs/025 §8). */
export function ExportTsigDialog({ zone, tsigKey, onClose }: ExportTsigDialogProps) {
  const account = useAccount();
  const { isRecentlyReauthenticated, clearReauthenticated } = useSession();
  const requireReauth = Boolean(account.policy?.require_reauth_for_download);
  const [needsReauth, setNeedsReauth] = useState(
    () => requireReauth && !isRecentlyReauthenticated(),
  );
  const [format, setFormat] = useState<TsigExportFormat>("base64");
  const [exported, setExported] = useState<TsigKeyExportResponse>();

  useEffect(() => {
    return () => {
      setExported(undefined);
    };
  }, []);

  const handleClose = () => {
    setExported(undefined);
    onClose();
  };

  const runExport = useAction(async (chosen: TsigExportFormat) => {
    try {
      const result = await api.exportTsigKey(zone, tsigKey.id, { format: chosen });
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
        reason="Exporting a TSIG key secret requires confirming your current password."
        onAuthenticated={() => {
          setNeedsReauth(false);
        }}
        onClose={handleClose}
      />
    );
  }

  const exportedValue =
    exported?.format === "bind_conf" ? (exported.bind_conf ?? "") : (exported?.secret ?? "");

  return (
    <Dialog
      title={
        <>
          Export TSIG key <Data value={tsigKey.key_name} />
        </>
      }
      blocking={exported !== undefined}
      onClose={handleClose}
    >
      {exported === undefined ? (
        <form
          noValidate
          className="stack"
          onSubmit={(e) => {
            e.preventDefault();
            runExport.run(format);
          }}
        >
          <Radios
            legend="Export format"
            value={format}
            options={tsigExportOptions}
            onChange={(value) => {
              setFormat(value as TsigExportFormat);
            }}
          />
          <ActionError title="Could not export TSIG key" error={runExport.error} />
          <div className="dialog-actions">
            <Button onPress={handleClose}>Cancel</Button>
            <Button type="submit" look="primary" isPending={runExport.pending}>
              Export secret
            </Button>
          </div>
        </form>
      ) : (
        <div className="stack">
          <Notice tone="warning" title="Copy or download this TSIG secret now">
            <p>
              This export has been recorded in the security audit log. Closing this dialog clears
              the secret from memory.
            </p>
          </Notice>
          <pre className="pem-box">
            <code>
              <Data value={exportedValue} />
            </code>
          </pre>
          <div className="row">
            <CopyButton what="TSIG secret" text={exportedValue} />
            <DownloadButton
              what="TSIG secret"
              filename={
                exported.format === "bind_conf"
                  ? `${tsigKey.name}.tsig.conf`
                  : `${tsigKey.name}.tsig.txt`
              }
              text={exportedValue}
            />
          </div>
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
