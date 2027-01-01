import { useEffect, useId, useMemo, useState } from "react";
import {
  lookupAlgorithm,
  resolveAlgorithmCatalog,
  supportsPqcEncodingFormat,
  type AlgorithmOption,
} from "../../api/algorithms";
import { api, ApiError, fieldError } from "../../api/client";
import { isProblem } from "../../api/problem";
import type {
  CreateManagedKeyRequest,
  ManagedKey,
  ManagedKeyCsrResponse,
  ManagedKeyDetail,
  ManagedKeyExportFormat,
  ManagedKeyPrivateResponse,
  PqcKeyFormat,
  Zone,
} from "../../api/types";
import { useAction } from "../../hooks/useAction";
import { useListPagination, usePaginated } from "../../hooks/useListPagination";
import { useResource } from "../../hooks/useResource";
import { effectiveViewRole, zoneCapabilities } from "../../layout/access";
import { useAccount, useSession } from "../../session/context";
import { ActionError, ChangeError, Loading, LoadError } from "../../ui/Async";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { ConfirmDialog } from "../../ui/ConfirmDialog";
import { CopyButton } from "../../ui/CopyButton";
import { Data } from "../../ui/Data";
import { Dialog } from "../../ui/Dialog";
import { DownloadButton } from "../../ui/DownloadButton";
import { Checkbox, Radios, SelectField, TextAreaField, TextField } from "../../ui/fields";
import { Notice } from "../../ui/Notice";
import { useNotify } from "../../ui/notifications";
import { PaginationBar } from "../../ui/PaginationBar";
import { ReauthDialog } from "../../ui/ReauthDialog";
import { Cell, HeaderCell, Row, Table } from "../../ui/Table";
import { Time } from "../../ui/Timestamp";
import { VirtualRows } from "../../ui/VirtualList";
import { keyOf, plain, raw } from "../../untrusted";
import { loadAllZones, useKeysSummary } from "./context";

const SCOPE_OPTIONS = [
  { value: "all", label: "All scopes" },
  { value: "zone", label: "Zone keys" },
  { value: "global", label: "Global keys" },
] as const;

const PQC_FORMAT_OPTIONS: readonly { value: PqcKeyFormat; label: string }[] = [
  { value: "seed", label: "seed (RFC 9881/9935 default)" },
  { value: "expanded", label: "expanded (priv-only)" },
  { value: "both", label: "both (seed + expanded)" },
];

const USAGE_OPTIONS = [
  { value: "tls", label: "TLS certificate key" },
  { value: "kem", label: "KEM / key encapsulation" },
  { value: "signing", label: "General signing" },
  { value: "dnssec", label: "DNSSEC" },
] as const;

function algorithmOptions(allowRsa16384: boolean, catalog: readonly AlgorithmOption[]) {
  return catalog
    .filter((a) => allowRsa16384 || a.algorithm !== "rsa-16384")
    .map((a) => ({
      value: a.algorithm,
      label: `${a.algorithm} — ${a.family}${a.post_quantum ? " (PQC)" : ""}${a.hybrid ? " [Hybrid]" : ""} · ${a.rfc}`,
    }));
}

/** Global vault for versioned classical & post-quantum asymmetric private keys (specs/025). */
export function ManagedKeysPage() {
  const account = useAccount();
  const { summary, reloadSummary } = useKeysSummary();
  const notify = useNotify();
  const [scopeFilter, setScopeFilter] = useState<"all" | "zone" | "global">("all");
  const [zoneFilter, setZoneFilter] = useState("");
  const [creating, setCreating] = useState(false);
  const [selectedKey, setSelectedKey] = useState<{
    zone: ManagedKey["zone"];
    keyId: string;
    ownerRecord: ManagedKey["owner_record"];
  } | null>(null);
  const { page, perPage, setPage, setPerPage } = useListPagination("managedKeys", 100);

  const keysRes = usePaginated(
    `keys/managed/${scopeFilter}/${zoneFilter}/${String(page)}/${String(perPage)}`,
    (signal) =>
      api.allManagedKeys(
        { scope: scopeFilter, zone: zoneFilter.trim() || undefined },
        perPage === "all" ? { perPage: "all" } : { page, perPage },
        signal,
      ),
  );
  const zonesRes = useResource("keys/managed-zones", loadAllZones);
  const profilesRes = useResource("zone-cert-profiles", (signal) => api.zoneCertProfiles(signal));

  const manageableZones = useMemo(
    () =>
      (zonesRes.data ?? []).filter(
        (z) => z.kind === "primary" && Boolean(zoneCapabilities(z).manage_certificates),
      ),
    [zonesRes.data],
  );
  const algorithmCatalog = useMemo(
    () => resolveAlgorithmCatalog(profilesRes.data?.algorithms),
    [profilesRes.data?.algorithms],
  );
  const canCreateAny = account.administrator || manageableZones.length > 0;
  const policy = profilesRes.data?.policy ?? summary.policy ?? account.policy;
  const counts = summary.managed_keys;
  const items = keysRes.items;

  const selectedZoneObj =
    selectedKey?.zone === null || selectedKey?.zone === undefined
      ? undefined
      : (zonesRes.data ?? []).find((z) => raw(z.name) === raw(selectedKey.zone ?? ""));
  const canEditSelectedDefaultView =
    selectedZoneObj?.kind === "primary" &&
    (effectiveViewRole(selectedZoneObj, "") === "editor" ||
      effectiveViewRole(selectedZoneObj, "") === "zone_admin");
  const selectedZoneDns01Enabled = Boolean(selectedZoneObj?.dns01_enabled);
  const selectedSelfServiceEligible =
    selectedKey?.zone !== null &&
    selectedKey?.zone !== undefined &&
    selectedZoneDns01Enabled &&
    canEditSelectedDefaultView &&
    selectedKey.keyId.trim().toLowerCase() !== "default" &&
    selectedKey.ownerRecord !== null &&
    selectedKey.ownerRecord !== undefined &&
    plain(selectedKey.ownerRecord).trim() !== "";
  const canManageSelected = (() => {
    if (selectedKey === null) return false;
    if (selectedKey.zone === null || selectedKey.zone === undefined) {
      return account.administrator;
    }
    if (account.administrator) return true;
    if (selectedZoneObj === undefined) return false;
    if (
      selectedZoneObj.kind === "primary" &&
      Boolean(zoneCapabilities(selectedZoneObj).manage_certificates)
    ) {
      return true;
    }
    return selectedSelfServiceEligible;
  })();
  const canDownloadSelected = (() => {
    if (selectedKey === null) return false;
    if (selectedKey.zone === null || selectedKey.zone === undefined) {
      return account.administrator;
    }
    if (canManageSelected) return true;
    if (selectedZoneObj === undefined) return false;
    return Boolean(zoneCapabilities(selectedZoneObj).download_certificates);
  })();

  const refreshAll = () => {
    keysRes.reload();
    reloadSummary();
  };

  return (
    <div className="stack-wide">
      <div className="toolbar">
        <p className="toolbar-text">
          Versioned classical and post-quantum (PQC) asymmetric private keys
          {counts !== undefined
            ? ` (${String(counts.total)} total: ${String(counts.zone)} zone, ${String(counts.global)} global, ${String(counts.post_quantum)} post-quantum)`
            : ""}
          .
        </p>
        {canCreateAny && (
          <Button
            look="primary"
            onPress={() => {
              setCreating(true);
            }}
          >
            New managed key
          </Button>
        )}
      </div>

      <div className="inline-form">
        <SelectField
          label="Scope"
          value={scopeFilter}
          options={SCOPE_OPTIONS}
          onChange={(v) => {
            setScopeFilter(v as "all" | "zone" | "global");
            if (page !== 1) setPage(1);
          }}
        />
        <TextField
          code
          label="Filter by zone"
          placeholder="example.net"
          value={zoneFilter}
          onChange={(v) => {
            setZoneFilter(v);
            if (page !== 1) setPage(1);
          }}
        />
      </div>

      {keysRes.loading && items === undefined ? (
        <Loading what="managed keys" />
      ) : keysRes.error !== undefined && items === undefined ? (
        <LoadError what="managed keys" error={keysRes.error} onRetry={keysRes.reload} />
      ) : items !== undefined && keysRes.totalCount === 0 && page === 1 ? (
        <p className="muted">No managed keys match the current filter.</p>
      ) : items !== undefined ? (
        <>
          {items.length === 0 ? (
            <p className="muted">This page has no managed keys.</p>
          ) : (
            <Table
              label="Managed keys vault"
              columns={[
                "Scope / Zone",
                "Key ID",
                "Algorithm",
                "Version",
                "Rotate on renew",
                "Bindings",
                "Actions",
              ]}
            >
              <VirtualRows
                items={items}
                enabled={perPage === "all"}
                colSpan={7}
                renderRow={(item) => {
                  const alg = lookupAlgorithm(plain(item.algorithm), algorithmCatalog);
                  return (
                    <Row key={`${item.zone ? keyOf(item.zone) : "@global"}:${item.key_id}`}>
                      <HeaderCell className="code">
                        {item.global ? (
                          <Badge tone="info">Global</Badge>
                        ) : (
                          <Data value={item.zone ?? ""} />
                        )}
                      </HeaderCell>
                      <Cell label="Key ID" className="code">
                        {item.key_id}
                        {item.description ? (
                          <div className="muted">
                            <Data value={item.description} />
                          </div>
                        ) : null}
                      </Cell>
                      <Cell label="Algorithm">
                        <span className="code">
                          <Data value={item.algorithm} />
                        </span>{" "}
                        {alg?.post_quantum && <Badge tone="info">PQC</Badge>}
                        {alg?.hybrid && <Badge tone="neutral">Hybrid</Badge>}
                      </Cell>
                      <Cell label="Version" className="code">
                        v{item.current_version}
                      </Cell>
                      <Cell label="Rotate on renew">
                        {item.rotate_on_renew ? "Yes" : "No (reuse)"}
                      </Cell>
                      <Cell label="Bindings" className="code">
                        {item.bindings.length === 0 ? (
                          <span className="muted">Unbound</span>
                        ) : (
                          item.bindings.map((b) => plain(b)).join(", ")
                        )}
                      </Cell>
                      <Cell className="cell-actions">
                        <Button
                          small
                          aria-label={`Manage key ${item.key_id}${item.zone ? ` of ${plain(item.zone)}` : ""}`}
                          onPress={() => {
                            setSelectedKey({
                              zone: item.zone ?? null,
                              keyId: item.key_id,
                              ownerRecord: item.owner_record ?? null,
                            });
                          }}
                        >
                          Manage
                        </Button>
                      </Cell>
                    </Row>
                  );
                }}
              />
            </Table>
          )}
          <PaginationBar
            what="managed keys"
            singular="managed key"
            shownCount={items.length}
            totalCount={keysRes.totalCount}
            page={page}
            perPage={perPage}
            totalPages={keysRes.totalPages}
            truncated={keysRes.truncated}
            loading={keysRes.loading}
            onPageChange={setPage}
            onPerPageChange={setPerPage}
            onSwitchToPaginated={() => {
              setPerPage(100);
            }}
          />
        </>
      ) : null}

      {creating && (
        <CreateManagedKeyDialog
          isGlobalAdmin={account.administrator}
          zones={manageableZones}
          loadingZones={zonesRes.loading && zonesRes.data === undefined}
          algorithmCatalog={algorithmCatalog}
          allowRsa16384={Boolean(policy?.allow_rsa_16384_generate)}
          onCreated={(created) => {
            setCreating(false);
            notify(`Managed key ${created.key_id} created.`);
            refreshAll();
          }}
          onClose={() => {
            setCreating(false);
          }}
        />
      )}

      {selectedKey !== null && (
        <ManagedKeyDetailDialog
          zone={selectedKey.zone ?? null}
          keyId={selectedKey.keyId}
          canManage={canManageSelected}
          canDownload={canDownloadSelected}
          canEditDefaultView={canEditSelectedDefaultView}
          zoneDns01Enabled={selectedZoneDns01Enabled}
          algorithmCatalog={algorithmCatalog}
          requireReauth={Boolean(policy?.require_reauth_for_download)}
          requireEncrypted={Boolean(policy?.require_encrypted_export)}
          allowRsa16384={Boolean(policy?.allow_rsa_16384_generate)}
          onChanged={refreshAll}
          onDeleted={() => {
            setSelectedKey(null);
            refreshAll();
          }}
          onClose={() => {
            setSelectedKey(null);
          }}
        />
      )}
    </div>
  );
}

function CreateManagedKeyDialog({
  isGlobalAdmin,
  zones,
  loadingZones,
  algorithmCatalog,
  allowRsa16384,
  onCreated,
  onClose,
}: {
  isGlobalAdmin: boolean;
  zones: readonly Zone[];
  loadingZones: boolean;
  algorithmCatalog: readonly AlgorithmOption[];
  allowRsa16384: boolean;
  onCreated: (created: ManagedKeyDetail) => void;
  onClose: () => void;
}) {
  const fileId = useId();
  const [scope, setScope] = useState<"zone" | "global">(
    zones.length > 0 || loadingZones ? "zone" : "global",
  );
  const effectiveScope: "zone" | "global" =
    zones.length === 0 && !loadingZones && isGlobalAdmin ? "global" : scope;
  const [selectedZone, setSelectedZone] = useState(() => (zones[0] ? plain(zones[0].name) : ""));
  const effectiveZone = selectedZone !== "" ? selectedZone : zones[0] ? plain(zones[0].name) : "";
  const [mode, setMode] = useState<"generate" | "import">("generate");
  const [keyId, setKeyId] = useState("");
  const [algorithm, setAlgorithm] = useState("ml-dsa-65");
  const [usage, setUsage] = useState("tls");
  const [description, setDescription] = useState("");
  const [rotateOnRenew, setRotateOnRenew] = useState(false);
  const [privateKeyPem, setPrivateKeyPem] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [localError, setLocalError] = useState<string>();

  useEffect(() => {
    return () => {
      setPrivateKeyPem("");
      setPassphrase("");
    };
  }, []);

  const create = useAction(async (targetZone: string | null, body: CreateManagedKeyRequest) => {
    const detail = await api.createManagedKey(targetZone, body);
    setPrivateKeyPem("");
    setPassphrase("");
    onCreated(detail);
  });

  const problem = (field: string) => fieldError(create.error, field);

  return (
    <Dialog title="New managed key" wide onClose={onClose}>
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          const cleanId = keyId.trim().toLowerCase();
          if (!/^[a-z0-9][a-z0-9_-]{0,62}$/.test(cleanId)) {
            setLocalError(
              "Key ID must start with a lowercase letter or digit and use only lowercase letters, digits, hyphens, or underscores.",
            );
            return;
          }
          if (effectiveScope === "zone" && effectiveZone.trim() === "") {
            setLocalError("Choose a zone.");
            return;
          }
          if (mode === "import" && privateKeyPem.trim() === "") {
            setLocalError("Paste or load a PEM or BIND v1.3 private key.");
            return;
          }
          setLocalError(undefined);
          const pass = passphrase;
          setPassphrase("");
          create.run(effectiveScope === "global" ? null : effectiveZone, {
            key_id: cleanId,
            algorithm,
            usage,
            ...(description.trim() !== "" ? { description: description.trim() } : {}),
            rotate_on_renew: rotateOnRenew,
            ...(mode === "import" ? { private_key_pem: privateKeyPem.trim() } : {}),
            ...(mode === "import" && pass !== "" ? { passphrase: pass } : {}),
          });
        }}
      >
        {isGlobalAdmin && zones.length > 0 && (
          <Radios
            legend="Key scope"
            value={effectiveScope}
            options={[
              { value: "zone", label: "Zone key (scoped to one primary zone)" },
              { value: "global", label: "Global key (cluster-wide administrator vault)" },
            ]}
            onChange={(v) => {
              setScope(v as "zone" | "global");
            }}
          />
        )}
        {effectiveScope === "zone" && zones.length > 0 && (
          <SelectField
            label="Zone"
            value={effectiveZone}
            options={zones.map((z) => ({ value: plain(z.name), label: plain(z.name) }))}
            onChange={setSelectedZone}
          />
        )}
        <Radios
          legend="Key source"
          value={mode}
          options={[
            { value: "generate", label: "Generate new key pair on server" },
            {
              value: "import",
              label: "Import existing private key (PEM PKCS#8/PKCS#1/SEC1/PQC or BIND v1.3)",
            },
          ]}
          onChange={(v) => {
            setMode(v as "generate" | "import");
            setLocalError(undefined);
          }}
        />
        <div className="form-grid">
          <TextField
            code
            autoFocus
            label="Key ID"
            placeholder="edge-pqc"
            value={keyId}
            onChange={(v) => {
              setKeyId(v);
              if (localError !== undefined) setLocalError(undefined);
            }}
            error={localError ?? problem("key_id")}
          />
          <SelectField label="Usage" value={usage} options={USAGE_OPTIONS} onChange={setUsage} />
        </div>
        <SelectField
          label="Algorithm"
          value={algorithm}
          options={algorithmOptions(mode === "import" || allowRsa16384, algorithmCatalog)}
          onChange={setAlgorithm}
          hint="Supports full classical + PQC suite: ML-DSA, SLH-DSA (12), Composite ML-DSA (18), ML-KEM/X-Wing, ECDSA/Brainpool, RSA 2048–16384 (default 4096), Ed25519/Ed448, X25519/X448."
          error={problem("algorithm")}
        />
        {mode === "import" && (
          <>
            <div className="field">
              <label htmlFor={fileId}>Load private key file (optional)</label>
              <input
                id={fileId}
                type="file"
                className="input"
                accept=".pem,.key,.private,.txt"
                onChange={(e) => {
                  const file = e.currentTarget.files?.[0];
                  if (!file) return;
                  void file.text().then((txt) => {
                    setPrivateKeyPem(txt);
                    setLocalError(undefined);
                  });
                }}
              />
            </div>
            <TextAreaField
              label="Private key (PEM or BIND v1.3)"
              rows={5}
              value={privateKeyPem}
              onChange={setPrivateKeyPem}
              error={problem("private_key_pem")}
            />
            <TextField
              label="Import passphrase (optional)"
              type="password"
              autoComplete="off"
              hint="Only needed when importing PBES2 encrypted PKCS#8 PEM."
              value={passphrase}
              onChange={setPassphrase}
              error={problem("passphrase")}
            />
          </>
        )}
        <TextField
          label="Description (optional)"
          placeholder="Purpose or owner notes"
          value={description}
          onChange={setDescription}
        />
        <Checkbox
          label="Rotate key version on certificate renewal (rotate_on_renew)"
          hint="Default off (reuses current version until rotated manually or required by CA)."
          checked={rotateOnRenew}
          onChange={setRotateOnRenew}
        />
        <ActionError title="Could not create managed key" error={create.error} />
        <div className="dialog-actions">
          <Button onPress={onClose}>Cancel</Button>
          <Button type="submit" look="primary" isPending={create.pending}>
            {mode === "import" ? "Import key" : "Generate key"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function ManagedKeyDetailDialog({
  zone,
  keyId,
  canManage,
  canDownload,
  canEditDefaultView,
  zoneDns01Enabled,
  algorithmCatalog,
  requireReauth,
  requireEncrypted,
  allowRsa16384,
  onChanged,
  onDeleted,
  onClose,
}: {
  zone: ManagedKey["zone"];
  keyId: string;
  canManage: boolean;
  canDownload: boolean;
  canEditDefaultView: boolean;
  zoneDns01Enabled: boolean;
  algorithmCatalog: readonly AlgorithmOption[];
  requireReauth: boolean;
  requireEncrypted: boolean;
  allowRsa16384: boolean;
  onChanged: () => void;
  onDeleted: () => void;
  onClose: () => void;
}) {
  const notify = useNotify();
  const detailRes = useResource(
    `managed-key/${zone ? keyOf(zone) : "@global"}/${keyId}`,
    (signal) => api.getManagedKey(zone ?? null, keyId, signal),
  );
  const [rotating, setRotating] = useState(false);
  const [csrOpen, setCsrOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [downloadingVer, setDownloadingVer] = useState<number | null>(null);

  const key = detailRes.data;
  const algInfo = key ? lookupAlgorithm(plain(key.algorithm), algorithmCatalog) : undefined;
  const selfServiceFromDetail =
    zone !== null &&
    zone !== undefined &&
    zoneDns01Enabled &&
    canEditDefaultView &&
    keyId.trim().toLowerCase() !== "default" &&
    key?.owner_record !== null &&
    key?.owner_record !== undefined &&
    plain(key.owner_record).trim() !== "";
  const effectiveCanManage = canManage || selfServiceFromDetail;
  const effectiveCanDownload = canDownload || selfServiceFromDetail;

  return (
    <Dialog
      title={
        <>
          Managed key <code>{keyId}</code>
          {zone ? (
            <>
              {" "}
              (<Data value={zone} />)
            </>
          ) : (
            " (global)"
          )}
        </>
      }
      wide
      onClose={onClose}
    >
      {detailRes.loading && key === undefined ? (
        <Loading what="managed key details" />
      ) : detailRes.error !== undefined && key === undefined ? (
        <LoadError what="managed key details" error={detailRes.error} onRetry={detailRes.reload} />
      ) : key !== undefined ? (
        <div className="stack-wide">
          <dl className="pairs">
            <div>
              <dt>Algorithm</dt>
              <dd className="code">
                <Data value={key.algorithm} /> ({key.key_bits} bits)
              </dd>
            </div>
            <div>
              <dt>Current version</dt>
              <dd className="code">v{key.current_version}</dd>
            </div>
            <div>
              <dt>Usage</dt>
              <dd className="code">
                <Data value={key.usage} />
              </dd>
            </div>
            <div>
              <dt>Bindings</dt>
              <dd className="code">
                {key.bindings.length === 0 ? "None" : key.bindings.map((b) => plain(b)).join(", ")}
              </dd>
            </div>
            {key.public_key_sha256 && (
              <div>
                <dt>Public key SHA-256</dt>
                <dd>
                  <code>
                    <Data value={key.public_key_sha256} />
                  </code>{" "}
                  <CopyButton what="public key SHA-256" text={key.public_key_sha256} />
                </dd>
              </div>
            )}
          </dl>

          {key.public_key_pem && (
            <div className="stack-tight">
              <div className="row">
                <h3>Current public key (SPKI PEM)</h3>
                <CopyButton what="public key PEM" text={key.public_key_pem} />
                <DownloadButton
                  what="public key PEM"
                  filename={`${key.key_id}-v${String(key.current_version)}.pub.pem`}
                  text={key.public_key_pem}
                />
              </div>
              <pre className="pem-box" tabIndex={0}>
                <code>
                  <Data value={key.public_key_pem} />
                </code>
              </pre>
            </div>
          )}

          {effectiveCanManage && (
            <>
              <div className="row">
                <Button
                  look="primary"
                  onPress={() => {
                    setRotating(true);
                  }}
                >
                  Rotate key version
                </Button>
                <Button
                  isDisabled={algInfo !== undefined && !algInfo.can_sign}
                  onPress={() => {
                    setCsrOpen(true);
                  }}
                >
                  Generate PKCS#10 CSR
                </Button>
                <Button
                  look="danger"
                  onPress={() => {
                    setDeleting(true);
                  }}
                >
                  Delete key
                </Button>
              </div>
              {algInfo !== undefined && !algInfo.can_sign && (
                <p className="field-hint">
                  Algorithm {algInfo.algorithm} cannot sign PKCS#10 CSRs.
                </p>
              )}
              <EditManagedKeyForm
                key={`${key.key_id}:${key.version ?? ""}`}
                zone={zone ?? null}
                managedKey={key}
                algorithmCatalog={algorithmCatalog}
                allowRsa16384={allowRsa16384}
                onSaved={() => {
                  detailRes.reload();
                  onChanged();
                }}
                onRead={detailRes.reload}
              />
            </>
          )}

          <section className="stack-tight" aria-labelledby="key-versions-heading">
            <h3 id="key-versions-heading">Key versions ({key.versions.length})</h3>
            <Table
              label="Managed key versions"
              columns={
                effectiveCanDownload
                  ? ["Version", "Algorithm", "Status", "Created", "Actions"]
                  : ["Version", "Algorithm", "Status", "Created"]
              }
            >
              {[...key.versions]
                .sort((a, b) => b.version - a.version)
                .map((ver) => (
                  <Row key={ver.version}>
                    <HeaderCell className="code">v{ver.version}</HeaderCell>
                    <Cell label="Algorithm" className="code">
                      <Data value={ver.algorithm} />
                    </Cell>
                    <Cell label="Status">
                      <Badge
                        tone={
                          ver.status === "active"
                            ? "ok"
                            : ver.status === "compromised"
                              ? "danger"
                              : ver.status === "staged"
                                ? "info"
                                : "neutral"
                        }
                      >
                        {ver.status}
                      </Badge>
                    </Cell>
                    <Cell label="Created">
                      {ver.created_at ? <Time value={ver.created_at} /> : "—"}
                    </Cell>
                    {effectiveCanDownload && (
                      <Cell className="cell-actions">
                        {!ver.private_missing && (
                          <Button
                            small
                            aria-label={`Download private key version ${String(ver.version)}`}
                            onPress={() => {
                              setDownloadingVer(ver.version);
                            }}
                          >
                            Download private key
                          </Button>
                        )}
                      </Cell>
                    )}
                  </Row>
                ))}
            </Table>
          </section>

          <div className="dialog-actions">
            <Button onPress={onClose}>Close</Button>
          </div>

          {rotating && (
            <RotateManagedKeyDialog
              zone={zone ?? null}
              keyId={key.key_id}
              currentAlgorithm={plain(key.algorithm)}
              algorithmCatalog={algorithmCatalog}
              allowRsa16384={allowRsa16384}
              onRotated={(updated) => {
                setRotating(false);
                detailRes.replace(updated);
                onChanged();
                notify(`Rotated ${key.key_id} to v${String(updated.current_version)}.`);
              }}
              onClose={() => {
                setRotating(false);
              }}
            />
          )}

          {csrOpen && (
            <GenerateManagedKeyCsrDialog
              zone={zone ?? null}
              managedKey={key}
              onClose={() => {
                setCsrOpen(false);
              }}
            />
          )}

          {deleting && (
            <ConfirmDialog
              title="Delete managed key"
              action="Delete key"
              failure="Could not delete managed key"
              onClose={() => {
                setDeleting(false);
              }}
              onRead={detailRes.reload}
              onConfirm={async () => {
                await api.deleteManagedKey(zone ?? null, key.key_id, key.version ?? undefined);
                setDeleting(false);
                notify(`Managed key ${key.key_id} deleted.`);
                onDeleted();
              }}
            >
              <p>
                Delete managed key <code>{key.key_id}</code>? Keys currently bound to an active
                certificate cannot be deleted.
              </p>
            </ConfirmDialog>
          )}

          {downloadingVer !== null && (
            <DownloadManagedKeyDialog
              zone={zone ?? null}
              keyId={key.key_id}
              version={downloadingVer}
              algorithm={
                key.versions.find((v) => v.version === downloadingVer)?.algorithm ?? key.algorithm
              }
              requireReauth={requireReauth}
              requireEncrypted={requireEncrypted}
              onClose={() => {
                setDownloadingVer(null);
              }}
            />
          )}
        </div>
      ) : null}
    </Dialog>
  );
}

function EditManagedKeyForm({
  zone,
  managedKey,
  algorithmCatalog,
  allowRsa16384,
  onSaved,
  onRead,
}: {
  zone: ManagedKey["zone"];
  managedKey: ManagedKeyDetail;
  algorithmCatalog: readonly AlgorithmOption[];
  allowRsa16384: boolean;
  onSaved: () => void;
  onRead: () => void;
}) {
  const notify = useNotify();
  const [rotateOnRenew, setRotateOnRenew] = useState(managedKey.rotate_on_renew);
  const [algorithm, setAlgorithm] = useState(() => plain(managedKey.algorithm));
  const [description, setDescription] = useState(() =>
    managedKey.description ? plain(managedKey.description) : "",
  );

  const save = useAction(async () => {
    await api.updateManagedKey(
      zone ?? null,
      managedKey.key_id,
      {
        rotate_on_renew: rotateOnRenew,
        algorithm,
        description: description.trim(),
      },
      managedKey.version ?? undefined,
    );
    notify(`Settings for ${managedKey.key_id} saved.`);
    onSaved();
  });

  return (
    <form
      noValidate
      className="card stack"
      onSubmit={(e) => {
        e.preventDefault();
        save.run();
      }}
    >
      <h3>Key policy</h3>
      <Checkbox
        label="Rotate key version automatically on renewal (rotate_on_renew)"
        checked={rotateOnRenew}
        onChange={setRotateOnRenew}
      />
      <div className="form-grid">
        <SelectField
          label="Default algorithm for next rotation"
          value={algorithm}
          options={algorithmOptions(allowRsa16384, algorithmCatalog)}
          onChange={setAlgorithm}
        />
        <TextField label="Description" value={description} onChange={setDescription} />
      </div>
      <ChangeError
        title="Could not update key settings"
        change={save}
        advice="Reload the key details before trying again."
        onRead={onRead}
      />
      <div>
        <Button type="submit" small isPending={save.pending}>
          Save key policy
        </Button>
      </div>
    </form>
  );
}

function RotateManagedKeyDialog({
  zone,
  keyId,
  currentAlgorithm,
  algorithmCatalog,
  allowRsa16384,
  onRotated,
  onClose,
}: {
  zone: ManagedKey["zone"];
  keyId: string;
  currentAlgorithm: string;
  algorithmCatalog: readonly AlgorithmOption[];
  allowRsa16384: boolean;
  onRotated: (updated: ManagedKeyDetail) => void;
  onClose: () => void;
}) {
  const [algorithm, setAlgorithm] = useState(currentAlgorithm);
  const [reason, setReason] = useState("manual");
  const [compromised, setCompromised] = useState(false);

  const rotate = useAction(async () => {
    const updated = await api.rotateManagedKey(zone ?? null, keyId, {
      algorithm,
      reason: reason.trim() || "manual",
      mark_previous_compromised: compromised,
    });
    onRotated(updated);
  });

  return (
    <Dialog title={`Rotate ${keyId}`} onClose={onClose}>
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          rotate.run();
        }}
      >
        <p>
          Generates a new active version (<code>vN+1</code>) while preserving all previous versions
          in history.
        </p>
        <SelectField
          label="Algorithm for new version"
          value={algorithm}
          options={algorithmOptions(allowRsa16384, algorithmCatalog)}
          onChange={setAlgorithm}
        />
        <TextField label="Rotation reason" value={reason} onChange={setReason} />
        <Checkbox
          label="Mark previous version as compromised"
          checked={compromised}
          onChange={setCompromised}
        />
        <ActionError title="Could not rotate key" error={rotate.error} />
        <div className="dialog-actions">
          <Button onPress={onClose}>Cancel</Button>
          <Button type="submit" look="primary" isPending={rotate.pending}>
            Rotate key
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function GenerateManagedKeyCsrDialog({
  zone,
  managedKey,
  onClose,
}: {
  zone: ManagedKey["zone"];
  managedKey: ManagedKeyDetail;
  onClose: () => void;
}) {
  const [commonName, setCommonName] = useState(() => (zone ? plain(zone) : ""));
  const [sansText, setSansText] = useState(() => (zone ? `${plain(zone)}\n*.${plain(zone)}` : ""));
  const [result, setResult] = useState<ManagedKeyCsrResponse>();
  const [localError, setLocalError] = useState<string>();

  const generate = useAction(async () => {
    const cn = commonName.trim();
    const sans = sansText
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter((s) => s !== "");
    if (cn === "" && sans.length === 0) {
      setLocalError("Enter a Common Name or at least one SAN.");
      return;
    }
    setLocalError(undefined);
    const resp = await api.generateManagedKeyCsr(zone ?? null, managedKey.key_id, {
      ...(cn !== "" ? { common_name: cn } : {}),
      ...(sans.length > 0 ? { sans } : {}),
      version: managedKey.current_version,
    });
    setResult(resp);
  });

  return (
    <Dialog title={`Generate PKCS#10 CSR (${managedKey.key_id})`} wide onClose={onClose}>
      {result === undefined ? (
        <form
          noValidate
          className="stack"
          onSubmit={(e) => {
            e.preventDefault();
            generate.run();
          }}
        >
          <TextField
            code
            autoFocus
            label="Common Name (CN)"
            placeholder="example.net"
            value={commonName}
            onChange={setCommonName}
            error={localError}
          />
          <TextAreaField
            label="Subject Alternative Names (SANs)"
            rows={3}
            hint="One DNS name per line."
            value={sansText}
            onChange={setSansText}
          />
          <ActionError title="Could not generate CSR" error={generate.error} />
          <div className="dialog-actions">
            <Button onPress={onClose}>Cancel</Button>
            <Button type="submit" look="primary" isPending={generate.pending}>
              Generate CSR
            </Button>
          </div>
        </form>
      ) : (
        <div className="stack">
          <p className="muted">
            Signed with <code>{result.key_id}</code> v{result.version} (
            <Data value={result.algorithm} />
            ).
          </p>
          <pre className="pem-box" tabIndex={0}>
            <code>
              <Data value={result.csr_pem} />
            </code>
          </pre>
          <div className="row">
            <CopyButton what="CSR PEM" text={result.csr_pem} />
            <DownloadButton
              what="CSR PEM"
              filename={`${result.key_id}-v${String(result.version)}.csr.pem`}
              text={result.csr_pem}
            />
          </div>
          <div className="dialog-actions">
            <Button look="primary" onPress={onClose}>
              Done
            </Button>
          </div>
        </div>
      )}
    </Dialog>
  );
}

function DownloadManagedKeyDialog({
  zone,
  keyId,
  version,
  algorithm,
  requireReauth,
  requireEncrypted,
  onClose,
}: {
  zone: ManagedKey["zone"];
  keyId: string;
  version: number;
  algorithm: ManagedKey["algorithm"];
  requireReauth: boolean;
  requireEncrypted: boolean;
  onClose: () => void;
}) {
  const { isRecentlyReauthenticated, clearReauthenticated } = useSession();
  const [needsReauth, setNeedsReauth] = useState(
    () => requireReauth && !isRecentlyReauthenticated(),
  );
  const [format, setFormat] = useState<ManagedKeyExportFormat>(() =>
    requireEncrypted ? "pkcs8_encrypted_pem" : "pkcs8_pem",
  );
  const [pqcFormat, setPqcFormat] = useState<PqcKeyFormat>("seed");
  const [passphrase, setPassphrase] = useState("");
  const [localError, setLocalError] = useState<string>();
  const [exported, setExported] = useState<ManagedKeyPrivateResponse>();

  const showPqcFormat = supportsPqcEncodingFormat(plain(algorithm));

  useEffect(() => {
    return () => {
      setPassphrase("");
      setExported(undefined);
    };
  }, []);

  const handleClose = () => {
    setPassphrase("");
    setExported(undefined);
    onClose();
  };

  const runExport = useAction(
    async (req: { format: ManagedKeyExportFormat; passphrase?: string }) => {
      try {
        const resp = await api.exportManagedKey(zone ?? null, keyId, version, {
          format: req.format,
          ...(req.passphrase !== undefined ? { passphrase: req.passphrase } : {}),
          ...(showPqcFormat ? { pqc_format: pqcFormat } : {}),
        });
        setExported(resp);
      } catch (error) {
        if (error instanceof ApiError && isProblem(error.problem, "reauth_required")) {
          clearReauthenticated();
          setNeedsReauth(true);
          return;
        }
        throw error;
      }
    },
  );

  if (needsReauth) {
    return (
      <ReauthDialog
        reason="Server policy requires confirming your current password before downloading a private key."
        onAuthenticated={() => {
          setNeedsReauth(false);
        }}
        onClose={handleClose}
      />
    );
  }

  return (
    <Dialog
      title={`Download private key ${keyId} v${String(version)}`}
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
            setPassphrase("");
            if (format === "pkcs8_encrypted_pem" && pass.length < 12) {
              setLocalError("Enter a passphrase of at least 12 characters.");
              return;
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
            options={
              requireEncrypted
                ? [
                    {
                      value: "pkcs8_encrypted_pem",
                      label: "Encrypted PKCS#8 PEM (required by server policy)",
                    },
                  ]
                : [
                    { value: "pkcs8_pem", label: "Unencrypted PKCS#8 PEM (default)" },
                    {
                      value: "pkcs8_encrypted_pem",
                      label: "Encrypted PKCS#8 PEM (optional passphrase >= 12 chars)",
                    },
                  ]
            }
            onChange={(v) => {
              setFormat(v as ManagedKeyExportFormat);
              setLocalError(undefined);
            }}
          />
          {showPqcFormat && (
            <SelectField
              label="PQC PKCS#8 encoding"
              value={pqcFormat}
              options={PQC_FORMAT_OPTIONS}
              onChange={(v) => {
                setPqcFormat(v as PqcKeyFormat);
              }}
              hint="RFC 9881/9935 encoding compatible with Go 1.27 and OpenSSL 3.5+."
            />
          )}
          {format === "pkcs8_encrypted_pem" && (
            <TextField
              autoFocus
              label="Encryption passphrase"
              type="password"
              autoComplete="new-password"
              hint="Minimum 12 characters."
              value={passphrase}
              onChange={(v) => {
                setPassphrase(v);
                if (localError !== undefined) setLocalError(undefined);
              }}
              error={localError}
            />
          )}
          <ActionError title="Could not export managed private key" error={runExport.error} />
          <div className="dialog-actions">
            <Button onPress={handleClose}>Cancel</Button>
            <Button type="submit" look="primary" isPending={runExport.pending}>
              Download private key
            </Button>
          </div>
        </form>
      ) : (
        <div className="stack">
          <Notice tone="warning" title="Private key material">
            <p>
              Format: <code>{exported.format}</code>
              {exported.pqc_format ? (
                <>
                  {" "}
                  (
                  <code>
                    <Data value={exported.pqc_format} />
                  </code>
                  )
                </>
              ) : null}
              . Closing this dialog clears the key from memory.
            </p>
          </Notice>
          <pre className="pem-box" tabIndex={0}>
            <code>
              <Data value={exported.private_key_pem} />
            </code>
          </pre>
          <div className="row">
            <CopyButton what="managed private key" text={exported.private_key_pem} />
            <DownloadButton
              what="managed private key"
              filename={`${exported.key_id}-v${String(exported.version)}.key.pem`}
              text={exported.private_key_pem}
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
