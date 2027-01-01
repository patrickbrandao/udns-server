import { useEffect, useId, useState } from "react";
import { api, ApiError, fieldError } from "../../api/client";
import { isProblem } from "../../api/problem";
import type {
  TlsCertificateInstallRequest,
  TlsCsrAlgorithm,
  TlsCsrRequest,
  TlsExportFormat,
  TlsExportTarget,
  TlsKeyExportResponse,
  TlsStatus,
} from "../../api/types";
import { useAction } from "../../hooks/useAction";
import { useResource } from "../../hooks/useResource";
import { useAccount, useSession } from "../../session/context";
import { ActionError, ChangeError, ResourceView } from "../../ui/Async";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { ConfirmDialog } from "../../ui/ConfirmDialog";
import { CopyButton } from "../../ui/CopyButton";
import { Data, DataList } from "../../ui/Data";
import { Dialog } from "../../ui/Dialog";
import { DownloadButton } from "../../ui/DownloadButton";
import { Checkbox, SelectField, TextAreaField, TextField } from "../../ui/fields";
import { Notice } from "../../ui/Notice";
import { useNotify } from "../../ui/notifications";
import { ReauthDialog } from "../../ui/ReauthDialog";
import { Time } from "../../ui/Timestamp";
import type { Untrusted } from "../../untrusted";
import { useKeysSummary } from "./context";

const csrAlgorithmOptions = [
  { value: "ecdsa-p256", label: "ECDSA P-256 (default)" },
  { value: "ecdsa-p384", label: "ECDSA P-384" },
  { value: "ed25519", label: "Ed25519" },
  { value: "rsa-2048", label: "RSA 2048" },
  { value: "rsa-3072", label: "RSA 3072" },
  { value: "rsa-4096", label: "RSA 4096" },
] as const;

const tlsExportFormatOptions = [
  { value: "pkcs8_pem", label: "Unencrypted PKCS#8 PEM (default)" },
  {
    value: "pkcs8_encrypted_pem",
    label: "Encrypted PKCS#8 PEM (optional passphrase >= 12 chars)",
  },
] as const;

const tlsEncryptedOnlyOptions = [
  {
    value: "pkcs8_encrypted_pem",
    label: "Encrypted PKCS#8 PEM (required by server policy, passphrase >= 12 chars)",
  },
] as const;

const sourceLabels: Record<TlsStatus["source"], string> = {
  none: "None",
  file: "Local file",
  acme: "ACME",
  managed: "Managed (API / Web)",
};

/** Global-Admin management of this node's TLS certificate, CSR workflow, and ACME account (specs/020). */
export function TlsKeysPage() {
  const { reloadSummary } = useKeysSummary();
  const notify = useNotify();
  const resource = useResource("keys/tls", (signal) => api.tlsStatus(signal));

  // Upload certificate & private key state
  const certFileId = useId();
  const keyFileId = useId();
  const csrCertFileId = useId();
  const [certPem, setCertPem] = useState("");
  const [keyPem, setKeyPem] = useState("");
  const [keyPassphrase, setKeyPassphrase] = useState("");
  const [allowExpired, setAllowExpired] = useState(false);
  const [installWarnings, setInstallWarnings] = useState<Untrusted[]>([]);
  const [installLocalError, setInstallLocalError] = useState<string>();

  // CSR generation & completion state
  const [csrCn, setCsrCn] = useState("");
  const [csrSans, setCsrSans] = useState("");
  const [csrAlg, setCsrAlg] = useState<TlsCsrAlgorithm>("ecdsa-p256");
  const [csrLocalError, setCsrLocalError] = useState<string>();
  const [completeCertPem, setCompleteCertPem] = useState("");
  const [completeAllowExpired, setCompleteAllowExpired] = useState(false);
  const [completeLocalError, setCompleteLocalError] = useState<string>();
  const [cancelingCsr, setCancelingCsr] = useState(false);

  // ACME & export dialogs
  const [rollingAcme, setRollingAcme] = useState(false);
  const [exportTarget, setExportTarget] = useState<TlsExportTarget>();

  useEffect(() => {
    return () => {
      setKeyPem("");
      setKeyPassphrase("");
    };
  }, []);

  const installCert = useAction(async (payload: TlsCertificateInstallRequest) => {
    const result = await api.installTlsCertificate(payload);
    setCertPem("");
    setKeyPem("");
    setKeyPassphrase("");
    setAllowExpired(false);
    setInstallWarnings(result.warnings);
    resource.replace(result.tls);
    reloadSummary();
    notify("Server TLS certificate installed and hot-reloaded.");
  });

  const generateCsr = useAction(async (payload: TlsCsrRequest) => {
    await api.generateTlsCsr(payload);
    setCsrCn("");
    setCsrSans("");
    resource.reload();
    reloadSummary();
    notify("Pending TLS CSR generated on this server.");
  });

  const completeCsr = useAction(async (payload: TlsCertificateInstallRequest) => {
    const result = await api.installTlsCertificate(payload);
    setCompleteCertPem("");
    setCompleteAllowExpired(false);
    setInstallWarnings(result.warnings);
    resource.replace(result.tls);
    reloadSummary();
    notify("Pending CSR completed and TLS certificate activated.");
  });

  const renewAcme = useAction(async () => {
    const next = await api.renewAcmeCertificate();
    resource.replace(next);
    reloadSummary();
    notify("ACME certificate renewal completed.");
  });

  const installProblem = (field: string) => fieldError(installCert.error, field);
  const csrProblem = (field: string) => fieldError(generateCsr.error, field);
  const completeProblem = (field: string) => fieldError(completeCsr.error, field);

  return (
    <ResourceView what="the server TLS status" resource={resource}>
      {(tls) => (
        <div className="stack-wide">
          {installWarnings.length > 0 && (
            <Notice tone="warning" title="Certificate warnings">
              {installWarnings.map((w, i) => (
                <p key={i}>
                  <Data sentence value={w} />
                </p>
              ))}
            </Notice>
          )}
          <section className="card stack" aria-labelledby="active-tls-heading">
            <div className="row">
              <h2 id="active-tls-heading">Active server TLS certificate</h2>
              <Badge tone={tls.present ? "ok" : "neutral"}>
                {tls.present ? "Active" : "Not configured"}
              </Badge>
              <Badge tone="info">{sourceLabels[tls.source]}</Badge>
              {tls.renewal_failing && <Badge tone="danger">Renewal failing</Badge>}
            </div>
            <p className="muted">
              Used locally by HTTPS, DoH (H1/H2/H3), DoT, DoQ, XoT, and XoQ on this server. TLS
              certificates are node-local and are not replicated over P2P sync.
            </p>
            {tls.last_error !== null && (
              <Notice tone="danger" title="Last certificate error">
                <p>
                  <Data sentence value={tls.last_error} />
                </p>
              </Notice>
            )}
            {tls.present ? (
              <dl className="pairs">
                <div>
                  <dt>Subject</dt>
                  <dd>{tls.subject === null ? "None" : <Data value={tls.subject} />}</dd>
                </div>
                <div>
                  <dt>SANs</dt>
                  <dd className="code">
                    {tls.sans.length === 0 ? "None" : <DataList values={tls.sans} />}
                  </dd>
                </div>
                <div>
                  <dt>Issuer</dt>
                  <dd>{tls.issuer === null ? "None" : <Data value={tls.issuer} />}</dd>
                </div>
                <div>
                  <dt>Key</dt>
                  <dd className="code">
                    {tls.key_algorithm ?? "Unknown"}
                    {tls.key_bits !== null && ` (${String(tls.key_bits)} bits)`}
                  </dd>
                </div>
                <div>
                  <dt>Valid from</dt>
                  <dd>{tls.not_before === null ? "Unknown" : <Time value={tls.not_before} />}</dd>
                </div>
                <div>
                  <dt>Valid until</dt>
                  <dd>{tls.not_after === null ? "Unknown" : <Time value={tls.not_after} />}</dd>
                </div>
                {tls.last_attempt !== null && (
                  <div>
                    <dt>Last attempt</dt>
                    <dd>
                      <Time value={tls.last_attempt} />
                    </dd>
                  </div>
                )}
                {tls.sha256_fingerprint !== null && (
                  <div>
                    <dt>SHA-256 fingerprint (XoT/XoQ pin)</dt>
                    <dd>
                      <code>
                        <Data value={tls.sha256_fingerprint} />
                      </code>{" "}
                      <CopyButton
                        what="SHA-256 fingerprint for XoT/XoQ pinning"
                        text={tls.sha256_fingerprint}
                      />
                    </dd>
                  </div>
                )}
              </dl>
            ) : (
              <Notice tone="info" title="No TLS certificate installed">
                <p>
                  Install a certificate chain and private key below, or generate a CSR on this
                  server so the private key never leaves the node.
                </p>
              </Notice>
            )}
            {tls.present && (
              <div className="row">
                <Button
                  onPress={() => {
                    setExportTarget("tls");
                  }}
                >
                  Export TLS private key
                </Button>
                {tls.chain_pem !== null && (
                  <DownloadButton
                    small={false}
                    label="Download certificate chain"
                    what="certificate chain PEM"
                    filename="server-tls-chain.pem"
                    text={tls.chain_pem}
                  />
                )}
              </div>
            )}
          </section>

          <section className="card stack" aria-labelledby="install-tls-heading">
            <h2 id="install-tls-heading">Install certificate &amp; private key</h2>
            <p className="muted">
              Upload or paste a leaf X.509 certificate chain and matching private key (ECDSA
              P-256/P-384, Ed25519, or RSA &ge; 2048 bits). The private key is sealed locally under{" "}
              <code>master.key</code> and applied with zero-drop hot-reload.
            </p>
            <form
              noValidate
              className="stack"
              onSubmit={(e) => {
                e.preventDefault();
                const trimmedCert = certPem.trim();
                const trimmedKey = keyPem.trim();
                if (trimmedCert === "") {
                  setInstallLocalError("Paste or load a PEM certificate chain.");
                  return;
                }
                if (trimmedKey === "") {
                  setInstallLocalError(
                    "Paste or load the matching PEM private key (or complete a pending CSR below).",
                  );
                  return;
                }
                setInstallLocalError(undefined);
                const pass = keyPassphrase;
                setKeyPassphrase("");
                installCert.run({
                  cert_pem: trimmedCert,
                  key_pem: trimmedKey,
                  ...(pass !== "" ? { passphrase: pass } : {}),
                  ...(allowExpired ? { allow_expired: true } : {}),
                });
              }}
            >
              <div className="form-grid">
                <div className="field">
                  <label htmlFor={certFileId}>Load certificate chain file (.pem/.crt)</label>
                  <input
                    id={certFileId}
                    type="file"
                    className="input"
                    accept=".pem,.crt,.cer,.txt"
                    onChange={(e) => {
                      const file = e.currentTarget.files?.[0];
                      if (file === undefined) return;
                      void file.text().then((content) => {
                        setCertPem(content);
                        setInstallLocalError(undefined);
                      });
                    }}
                  />
                </div>
                <div className="field">
                  <label htmlFor={keyFileId}>Load private key file (.pem/.key)</label>
                  <input
                    id={keyFileId}
                    type="file"
                    className="input"
                    accept=".pem,.key,.txt"
                    onChange={(e) => {
                      const file = e.currentTarget.files?.[0];
                      if (file === undefined) return;
                      void file.text().then((content) => {
                        setKeyPem(content);
                        setInstallLocalError(undefined);
                      });
                    }}
                  />
                </div>
              </div>
              <TextAreaField
                label="Certificate chain (PEM)"
                rows={4}
                value={certPem}
                onChange={(value) => {
                  setCertPem(value);
                  if (installLocalError !== undefined) setInstallLocalError(undefined);
                }}
                error={installProblem("cert_pem")}
              />
              <TextAreaField
                label="Private key (PEM)"
                rows={4}
                value={keyPem}
                onChange={(value) => {
                  setKeyPem(value);
                  if (installLocalError !== undefined) setInstallLocalError(undefined);
                }}
                error={installProblem("key_pem")}
              />
              <TextField
                label="Private key passphrase (optional)"
                type="password"
                autoComplete="off"
                hint="Only needed if the private key is PBES2 encrypted PKCS#8 PEM."
                value={keyPassphrase}
                onChange={setKeyPassphrase}
                error={installProblem("passphrase")}
              />
              <Checkbox
                label="Allow expired certificate"
                hint="Only check if you explicitly intend to install an already-expired certificate."
                checked={allowExpired}
                onChange={setAllowExpired}
              />
              {installLocalError !== undefined && (
                <p className="field-error" role="alert">
                  {installLocalError}
                </p>
              )}
              <ChangeError
                title="Could not install TLS certificate"
                change={installCert}
                known={["cert_pem", "key_pem", "passphrase"].some(
                  (f) => installProblem(f) !== undefined,
                )}
                advice="Read what is there now to check whether the certificate was installed."
                onRead={resource.reload}
              />
              <div className="row">
                <Button type="submit" look="primary" isPending={installCert.pending}>
                  Install certificate
                </Button>
              </div>
            </form>
          </section>

          <section className="card stack" aria-labelledby="csr-heading">
            <h2 id="csr-heading">Generate CSR on server</h2>
            <p className="muted">
              Generate the private key locally so it never leaves this server. Submit the PKCS#10
              CSR to your CA, then upload only the signed public certificate chain to activate it.
            </p>
            {tls.pending_csr === null ? (
              <form
                noValidate
                className="stack"
                onSubmit={(e) => {
                  e.preventDefault();
                  const cn = csrCn.trim();
                  const sans = csrSans
                    .split(/[\s,]+/)
                    .map((s) => s.trim())
                    .filter((s) => s !== "");
                  if (cn === "" && sans.length === 0) {
                    setCsrLocalError(
                      "Enter a Common Name (CN) or at least one Subject Alternative Name (SAN).",
                    );
                    return;
                  }
                  setCsrLocalError(undefined);
                  generateCsr.run({
                    ...(cn !== "" ? { common_name: cn } : {}),
                    ...(sans.length > 0 ? { sans } : {}),
                    key_algorithm: csrAlg,
                  });
                }}
              >
                <div className="form-grid">
                  <TextField
                    code
                    label="Common name (CN)"
                    placeholder="ns1.example.net"
                    value={csrCn}
                    onChange={(value) => {
                      setCsrCn(value);
                      if (csrLocalError !== undefined) setCsrLocalError(undefined);
                    }}
                    error={csrProblem("common_name")}
                  />
                  <SelectField
                    label="Key algorithm"
                    value={csrAlg}
                    options={csrAlgorithmOptions}
                    onChange={(value) => {
                      setCsrAlg(value as TlsCsrAlgorithm);
                    }}
                    error={csrProblem("key_algorithm")}
                  />
                </div>
                <TextAreaField
                  label="Subject Alternative Names (SANs)"
                  rows={2}
                  placeholder="ns1.example.net&#10;dns.example.net"
                  hint="Hostnames or IP addresses, separated by newlines or commas."
                  value={csrSans}
                  onChange={(value) => {
                    setCsrSans(value);
                    if (csrLocalError !== undefined) setCsrLocalError(undefined);
                  }}
                  error={csrProblem("sans")}
                />
                {csrLocalError !== undefined && (
                  <p className="field-error" role="alert">
                    {csrLocalError}
                  </p>
                )}
                <ChangeError
                  title="Could not generate CSR"
                  change={generateCsr}
                  known={["common_name", "sans", "key_algorithm"].some(
                    (f) => csrProblem(f) !== undefined,
                  )}
                  advice="Read what is there now to check whether a pending CSR was created."
                  onRead={resource.reload}
                />
                <div className="row">
                  <Button type="submit" look="primary" isPending={generateCsr.pending}>
                    Generate CSR
                  </Button>
                </div>
              </form>
            ) : (
              <div className="stack">
                <Notice tone="info" title="Pending CSR awaiting signed certificate">
                  <p>
                    Generated <Time value={tls.pending_csr.created_at} /> for{" "}
                    <code>
                      <Data value={tls.pending_csr.common_name} />
                    </code>{" "}
                    ({tls.pending_csr.key_algorithm}, {tls.pending_csr.key_bits} bits). Uncompleted
                    pending CSR keys are automatically purged after 30 days.
                  </p>
                </Notice>
                <dl className="pairs">
                  <div>
                    <dt>Common name</dt>
                    <dd className="code">
                      <Data value={tls.pending_csr.common_name} />
                    </dd>
                  </div>
                  <div>
                    <dt>SANs</dt>
                    <dd className="code">
                      {tls.pending_csr.sans.length === 0 ? (
                        "None"
                      ) : (
                        <DataList values={tls.pending_csr.sans} />
                      )}
                    </dd>
                  </div>
                </dl>
                <pre className="pem-box">
                  <code>
                    <Data value={tls.pending_csr.csr_pem} />
                  </code>
                </pre>
                <div className="row">
                  <CopyButton what="CSR PEM" text={tls.pending_csr.csr_pem} />
                  <DownloadButton
                    what="CSR PEM"
                    filename="server.csr.pem"
                    text={tls.pending_csr.csr_pem}
                  />
                  <Button
                    look="danger"
                    small
                    onPress={() => {
                      setCancelingCsr(true);
                    }}
                  >
                    Cancel pending CSR
                  </Button>
                </div>
                <form
                  noValidate
                  className="stack"
                  onSubmit={(e) => {
                    e.preventDefault();
                    const trimmed = completeCertPem.trim();
                    if (trimmed === "") {
                      setCompleteLocalError("Paste or load the signed certificate chain PEM.");
                      return;
                    }
                    setCompleteLocalError(undefined);
                    completeCsr.run({
                      cert_pem: trimmed,
                      complete_csr: true,
                      ...(completeAllowExpired ? { allow_expired: true } : {}),
                    });
                  }}
                >
                  <h3>Complete CSR</h3>
                  <div className="field">
                    <label htmlFor={csrCertFileId}>Load signed certificate chain (.pem/.crt)</label>
                    <input
                      id={csrCertFileId}
                      type="file"
                      className="input"
                      accept=".pem,.crt,.cer,.txt"
                      onChange={(e) => {
                        const file = e.currentTarget.files?.[0];
                        if (file === undefined) return;
                        void file.text().then((content) => {
                          setCompleteCertPem(content);
                          setCompleteLocalError(undefined);
                        });
                      }}
                    />
                  </div>
                  <TextAreaField
                    label="Signed certificate chain (PEM)"
                    rows={4}
                    value={completeCertPem}
                    onChange={(value) => {
                      setCompleteCertPem(value);
                      if (completeLocalError !== undefined) setCompleteLocalError(undefined);
                    }}
                    error={completeLocalError ?? completeProblem("cert_pem")}
                  />
                  <Checkbox
                    label="Allow expired certificate when completing CSR"
                    checked={completeAllowExpired}
                    onChange={setCompleteAllowExpired}
                  />
                  <ChangeError
                    title="Could not complete CSR"
                    change={completeCsr}
                    known={completeProblem("cert_pem") !== undefined}
                    advice="Read what is there now to check whether the CSR was completed."
                    onRead={resource.reload}
                  />
                  <div className="row">
                    <Button type="submit" look="primary" isPending={completeCsr.pending}>
                      Complete CSR
                    </Button>
                  </div>
                </form>
              </div>
            )}
          </section>

          <section className="card stack" aria-labelledby="acme-heading">
            <h2 id="acme-heading">ACME automatic certificates</h2>
            {tls.acme?.enabled ? (
              <>
                <dl className="pairs">
                  <div>
                    <dt>Directory</dt>
                    <dd className="code">
                      <Data value={tls.acme.directory} />
                    </dd>
                  </div>
                  <div>
                    <dt>Account URL</dt>
                    <dd className="code">
                      {tls.acme.account_url === null ? (
                        "Not registered yet"
                      ) : (
                        <Data value={tls.acme.account_url} />
                      )}
                    </dd>
                  </div>
                  <div>
                    <dt>Email</dt>
                    <dd>{tls.acme.email === null ? "None" : <Data value={tls.acme.email} />}</dd>
                  </div>
                  <div>
                    <dt>Account key thumbprint</dt>
                    <dd>
                      {tls.acme.account_key_thumbprint === null ? (
                        "None"
                      ) : (
                        <>
                          <code>
                            <Data value={tls.acme.account_key_thumbprint} />
                          </code>{" "}
                          <CopyButton
                            what="ACME account key thumbprint"
                            text={tls.acme.account_key_thumbprint}
                          />
                        </>
                      )}
                    </dd>
                  </div>
                </dl>
                <ChangeError
                  title="Could not renew ACME certificate"
                  change={renewAcme}
                  advice="Read what is there now to check whether the certificate was renewed."
                  onRead={resource.reload}
                />
                <div className="row">
                  <Button
                    look="primary"
                    isPending={renewAcme.pending}
                    onPress={() => {
                      renewAcme.run();
                    }}
                  >
                    Renew certificate
                  </Button>
                  <Button
                    onPress={() => {
                      setRollingAcme(true);
                    }}
                  >
                    Roll ACME account key
                  </Button>
                  <Button
                    onPress={() => {
                      setExportTarget("acme");
                    }}
                  >
                    Export ACME account key
                  </Button>
                </div>
              </>
            ) : (
              <Notice tone="info" title="ACME is not configured">
                <p>
                  Configure <code>https.acme</code> on this server to enable automatic certificate
                  issuance and ACME account key management.
                </p>
              </Notice>
            )}
          </section>

          {cancelingCsr && (
            <ConfirmDialog
              title="Cancel pending CSR"
              action="Cancel CSR"
              failure="Could not cancel the pending CSR"
              onClose={() => {
                setCancelingCsr(false);
              }}
              onRead={resource.reload}
              onConfirm={async () => {
                await api.cancelTlsCsr();
                setCancelingCsr(false);
                setCompleteCertPem("");
                resource.reload();
                reloadSummary();
                notify("Pending CSR cancelled and private key removed.");
              }}
            >
              <p>
                This permanently removes the pending CSR private key from this server. Any
                certificate issued by a CA for that CSR will no longer be usable.
              </p>
            </ConfirmDialog>
          )}

          {rollingAcme && (
            <ConfirmDialog
              title="Roll ACME account key"
              action="Roll account key"
              failure="Could not roll the ACME account key"
              look="primary"
              onClose={() => {
                setRollingAcme(false);
              }}
              onRead={resource.reload}
              onConfirm={async () => {
                const res = await api.rollAcmeAccountKey();
                setRollingAcme(false);
                resource.replace(res.tls);
                reloadSummary();
                notify("ACME account key rolled successfully.");
              }}
            >
              <p>
                Generates a new ACME account private key and registers the key change with the CA
                via RFC 8555 <code>keyChange</code>. The new key is saved atomically only after the
                CA confirms the change.
              </p>
            </ConfirmDialog>
          )}

          {exportTarget !== undefined && (
            <TlsExportDialog
              target={exportTarget}
              onClose={() => {
                setExportTarget(undefined);
              }}
            />
          )}
        </div>
      )}
    </ResourceView>
  );
}

function TlsExportDialog({ target, onClose }: { target: TlsExportTarget; onClose: () => void }) {
  const account = useAccount();
  const { isRecentlyReauthenticated, clearReauthenticated } = useSession();
  const requireReauth = Boolean(account.policy?.require_reauth_for_download);
  const requireEncrypted = Boolean(account.policy?.require_encrypted_export);
  const [needsReauth, setNeedsReauth] = useState(
    () => requireReauth && !isRecentlyReauthenticated(),
  );
  const [format, setFormat] = useState<TlsExportFormat>(() =>
    requireEncrypted ? "pkcs8_encrypted_pem" : "pkcs8_pem",
  );
  const [passphrase, setPassphrase] = useState("");
  const [confirmPassphrase, setConfirmPassphrase] = useState("");
  const [localError, setLocalError] = useState<string>();
  const [exported, setExported] = useState<TlsKeyExportResponse>();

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

  const runExport = useAction(async (req: { format: TlsExportFormat; passphrase?: string }) => {
    try {
      const result = await api.exportTlsKey({
        target,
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
        reason={
          target === "tls"
            ? "Exporting the server TLS private key requires confirming your current password."
            : "Exporting the ACME account private key requires confirming your current password."
        }
        onAuthenticated={() => {
          setNeedsReauth(false);
        }}
        onClose={handleClose}
      />
    );
  }

  const label = target === "tls" ? "server TLS private key" : "ACME account private key";
  const problem = (field: string) => fieldError(runExport.error, field);

  return (
    <Dialog
      title={target === "tls" ? "Export server TLS private key" : "Export ACME account private key"}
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
            options={requireEncrypted ? tlsEncryptedOnlyOptions : tlsExportFormatOptions}
            onChange={(value) => {
              setFormat(value as TlsExportFormat);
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
                hint="Minimum 12 characters. Protects the exported PKCS#8 PEM file."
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
            <ActionError title={`Could not export ${label}`} error={runExport.error} />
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
          <pre className="pem-box">
            <code>
              <Data value={exported.private_key_pem} />
            </code>
          </pre>
          <div className="row">
            <CopyButton what={label} text={exported.private_key_pem} />
            <DownloadButton
              what={label}
              filename={target === "tls" ? "server-tls.key.pem" : "acme-account.key.pem"}
              text={exported.private_key_pem}
            />
          </div>
          {exported.chain_pem !== null && (
            <div className="stack-tight">
              <p className="field-hint">Public certificate chain</p>
              <pre className="pem-box">
                <code>
                  <Data value={exported.chain_pem} />
                </code>
              </pre>
              <div className="row">
                <CopyButton what="certificate chain PEM" text={exported.chain_pem} />
                <DownloadButton
                  what="certificate chain PEM"
                  filename="server-tls-chain.pem"
                  text={exported.chain_pem}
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
