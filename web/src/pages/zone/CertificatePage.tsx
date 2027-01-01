import { useEffect, useId, useMemo, useState } from "react";
import { useSearchParams } from "react-router";
import {
  isReverseZoneName,
  resolveAlgorithmCatalog,
  supportsPqcEncodingFormat,
  type AlgorithmOption,
} from "../../api/algorithms";
import {
  api,
  ApiError,
  fieldError,
  type PrivateDownloadOptions,
  type ZoneCertArtifactFile,
} from "../../api/client";
import { isProblem } from "../../api/problem";
import type {
  ConfigureZoneCertRequest,
  CreateRecordCertRequest,
  ManagedKey,
  PqcKeyFormat,
  RevocationReason,
  ZoneCertificate,
  ZoneCertificateVersionDetail,
  ZoneCertificateVersionSummary,
  ZoneCertProfileInfo,
} from "../../api/types";
import { useAction } from "../../hooks/useAction";
import { useListPagination, usePaginated } from "../../hooks/useListPagination";
import { useResource } from "../../hooks/useResource";
import { effectiveViewRole } from "../../layout/access";
import { useAccount, useSession } from "../../session/context";
import { ActionError, ChangeError, Loading, LoadError } from "../../ui/Async";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { CertStatusBadge } from "../../ui/CertStatusBadge";
import { CopyButton } from "../../ui/CopyButton";
import { Data, DataList } from "../../ui/Data";
import { Dialog } from "../../ui/Dialog";
import { triggerFileDownload, triggerJsonDownload } from "../../ui/downloadText";
import { Checkbox, SelectField, TextAreaField, TextField } from "../../ui/fields";
import { Notice } from "../../ui/Notice";
import { useNotify } from "../../ui/notifications";
import { PaginationBar } from "../../ui/PaginationBar";
import { ReauthDialog } from "../../ui/ReauthDialog";
import { Cell, HeaderCell, Row, Table } from "../../ui/Table";
import { Time } from "../../ui/Timestamp";
import { VirtualRows } from "../../ui/VirtualList";
import { keyOf, plain } from "../../untrusted";
import { useZone } from "./context";

const REVOCATION_REASONS: readonly { value: RevocationReason; label: string }[] = [
  { value: "unspecified", label: "Unspecified" },
  { value: "keyCompromise", label: "Key compromise (forces key rotation on reissue)" },
  { value: "affiliationChanged", label: "Affiliation changed" },
  { value: "superseded", label: "Superseded" },
  { value: "cessationOfOperation", label: "Cessation of operation" },
];

const PQC_FORMAT_OPTIONS: readonly { value: PqcKeyFormat; label: string }[] = [
  { value: "seed", label: "seed (RFC 9881/9935 default)" },
  { value: "expanded", label: "expanded (priv-only)" },
  { value: "both", label: "both (seed + expanded)" },
];

const HASH_ROWS: readonly {
  key: keyof NonNullable<ZoneCertificate["hashes"]>;
  label: string;
}[] = [
  { key: "bundle_sha256", label: "Bundle (SHA256SUMS)" },
  { key: "certificate_sha256", label: "cert.pem" },
  { key: "intermediate_sha256", label: "chain.pem" },
  { key: "fullchain_sha256", label: "fullchain.pem" },
  { key: "public_key_sha256", label: "pubkey.pem" },
  { key: "private_key_sha256", label: "privkey.pem" },
];

const PUBLIC_FILES: readonly ZoneCertArtifactFile[] = [
  "cert.pem",
  "chain.pem",
  "fullchain.pem",
  "pubkey.pem",
  "SHA256SUMS",
];

function signingAlgorithms(allowRsa16384: boolean, catalog: readonly AlgorithmOption[]) {
  return catalog.filter((a) => a.can_sign && (allowRsa16384 || a.algorithm !== "rsa-16384"));
}

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

function encodeKeyChoice(keyId: string | null | undefined, isGlobal: boolean): string {
  const trimmed = (keyId ?? "").trim();
  if (trimmed === "") return "";
  return `${isGlobal ? "global" : "zone"}:${trimmed}`;
}

function decodeKeyChoice(choice: string): { keyId: string; isGlobal: boolean } {
  if (choice.startsWith("global:")) {
    return { keyId: choice.slice("global:".length), isGlobal: true };
  }
  if (choice.startsWith("zone:")) {
    return { keyId: choice.slice("zone:".length), isGlobal: false };
  }
  return { keyId: choice, isGlobal: false };
}

function buildManagedKeyOptions(
  autoLabel: string,
  zoneKeys: readonly ManagedKey[],
  globalKeys: readonly ManagedKey[],
  current?: { keyId: string; isGlobal: boolean },
): { value: string; label: string }[] {
  const opts: { value: string; label: string }[] = [{ value: "", label: autoLabel }];
  for (const k of zoneKeys) {
    opts.push({
      value: encodeKeyChoice(k.key_id, false),
      label: `${k.key_id} (${plain(k.algorithm)} v${String(k.current_version)})`,
    });
  }
  for (const k of globalKeys) {
    opts.push({
      value: encodeKeyChoice(k.key_id, true),
      label: `${k.key_id} (global · ${plain(k.algorithm)} v${String(k.current_version)})`,
    });
  }
  if (current && current.keyId !== "") {
    const currentValue = encodeKeyChoice(current.keyId, current.isGlobal);
    if (!opts.some((o) => o.value === currentValue)) {
      opts.push({
        value: currentValue,
        label: current.isGlobal ? `${current.keyId} (global)` : current.keyId,
      });
    }
  }
  return opts;
}

function isExpectedQuietError(error: unknown): boolean {
  return error instanceof ApiError && (error.status === 403 || error.status === 404);
}

/** Zone-level automatic & manual TLS certificate management (specs/025). */
export function CertificatePage() {
  const account = useAccount();
  const { isRecentlyReauthenticated, clearReauthenticated } = useSession();
  const {
    zone,
    reload: reloadZone,
    canEdit,
    hasDefaultView,
    canManageCertificates,
    canDownloadCertificates,
  } = useZone();
  const notify = useNotify();
  const [params, setParams] = useSearchParams();
  const selectedCertId = (params.get("cert") ?? "default").trim() || "default";
  const [defaultForbiddenZone, setDefaultForbiddenZone] = useState<string | null>(null);
  const {
    page: historyPage,
    perPage: historyPerPage,
    setPage: setHistoryPage,
    setPerPage: setHistoryPerPage,
  } = useListPagination("certificateHistory", 50);

  const isIneligible = zone.kind !== "primary" || isReverseZoneName(plain(zone.name));
  const isZoneDisabled = zone.disabled === true;
  const zoneKey = keyOf(zone.name);

  const listResource = useResource(
    isIneligible ? "zone-certs/ineligible" : `zone-certs/${zoneKey}`,
    (signal) =>
      isIneligible
        ? Promise.resolve({ items: [] as ZoneCertificate[], next_cursor: null })
        : api.listZoneCertificates(zone.name, { perPage: "all" }, signal),
  );
  const selectedResource = useResource(
    isIneligible ? "zone-cert/ineligible" : `zone-cert/${zoneKey}/${selectedCertId}`,
    (signal) =>
      isIneligible
        ? Promise.resolve(undefined)
        : selectedCertId === "default"
          ? api.zoneCertificate(zone.name, signal).then(
              (data) => {
                setDefaultForbiddenZone((prev) => (prev === zoneKey ? null : prev));
                return data;
              },
              (error: unknown) => {
                if (error instanceof ApiError && error.status === 403) {
                  setDefaultForbiddenZone(zoneKey);
                } else {
                  setDefaultForbiddenZone((prev) => (prev === zoneKey ? null : prev));
                }
                throw error;
              },
            )
          : api.getZoneCertificate(zone.name, selectedCertId, signal),
  );
  const historyResource = usePaginated(
    isIneligible
      ? "zone-cert-history/ineligible"
      : `zone-cert-history/${zoneKey}/${selectedCertId}/${String(historyPage)}/${String(historyPerPage)}`,
    (signal) =>
      isIneligible
        ? Promise.resolve({ items: [] as ZoneCertificateVersionSummary[], next_cursor: null })
        : api
            .zoneCertificateHistory(
              zone.name,
              selectedCertId,
              historyPerPage === "all"
                ? { perPage: "all" }
                : { page: historyPage, perPage: historyPerPage },
              signal,
            )
            .catch((error: unknown) => {
              if (isExpectedQuietError(error)) {
                return { items: [] as ZoneCertificateVersionSummary[], next_cursor: null };
              }
              throw error;
            }),
  );
  const profilesResource = useResource("zone-cert-profiles", (signal) =>
    api.zoneCertProfiles(signal),
  );
  const keysResource = useResource(
    isIneligible ? "zone-keys/ineligible" : `zone-keys/${keyOf(zone.name)}`,
    (signal) =>
      isIneligible
        ? Promise.resolve({ items: [] as ManagedKey[], next_cursor: null })
        : api.listZoneManagedKeys(zone.name, { perPage: "all" }, signal).catch((error: unknown) => {
            if (isExpectedQuietError(error)) {
              return { items: [] as ManagedKey[], next_cursor: null };
            }
            throw error;
          }),
  );
  const globalKeysResource = useResource(
    isIneligible || !account.administrator ? "global-keys/none" : "global-keys/all",
    (signal) =>
      isIneligible || !account.administrator
        ? Promise.resolve({ items: [] as ManagedKey[], next_cursor: null })
        : api
            .allManagedKeys({ scope: "global" }, { perPage: "all" }, signal)
            .catch((error: unknown) => {
              if (isExpectedQuietError(error)) {
                return { items: [] as ManagedKey[], next_cursor: null };
              }
              throw error;
            }),
  );

  const policy = profilesResource.data?.policy ?? account.policy;
  const requireReauth = Boolean(policy?.require_reauth_for_download);
  const requireEncrypted = Boolean(policy?.require_encrypted_export);
  const allowRsa16384 = Boolean(policy?.allow_rsa_16384_generate);
  const algorithmCatalog = useMemo(
    () => resolveAlgorithmCatalog(profilesResource.data?.algorithms),
    [profilesResource.data?.algorithms],
  );

  const [creatingRecordCert, setCreatingRecordCert] = useState(false);
  const [revoking, setRevoking] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [inspectingVersion, setInspectingVersion] = useState<number | null>(null);

  // Download options (voluntary encryption, mandatory only when requireEncrypted === true)
  const [encryptDownload, setEncryptDownload] = useState(false);
  const [downloadPassphrase, setDownloadPassphrase] = useState("");
  const [pqcFormat, setPqcFormat] = useState<PqcKeyFormat>("seed");
  const [downloadLocalError, setDownloadLocalError] = useState<string>();
  const [pendingReauth, setPendingReauth] = useState<{
    kind: "privkey" | "bundle";
    opts: PrivateDownloadOptions;
  } | null>(null);

  useEffect(() => {
    return () => {
      setDownloadPassphrase("");
    };
  }, []);

  const refreshAll = () => {
    listResource.reload();
    selectedResource.reload();
    historyResource.reload();
    keysResource.reload();
    globalKeysResource.reload();
    reloadZone();
  };

  const selectCert = (certId: string) => {
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        if (certId === "default") next.delete("cert");
        else next.set("cert", certId);
        next.delete("page");
        return next;
      },
      { replace: true },
    );
  };

  const cert = selectedResource.data;
  const certItems = listResource.data?.items;
  const profiles = profilesResource.data?.profiles ?? [];
  const zoneKeys = keysResource.data?.items ?? [];
  const globalKeys = globalKeysResource.data?.items ?? [];

  const defaultCertForbidden =
    selectedCertId === "default" &&
    selectedResource.error instanceof ApiError &&
    selectedResource.error.status === 403;
  const hasDefaultInList = certItems?.some((item) => item.cert_id === "default") ?? false;
  const defaultForbidden =
    defaultCertForbidden || (defaultForbiddenZone === zoneKey && !hasDefaultInList);

  const firstVisibleRecordCert = useMemo(
    () => (certItems ?? []).find((item) => item.cert_id !== "default"),
    [certItems],
  );

  useEffect(() => {
    if (!defaultCertForbidden || firstVisibleRecordCert === undefined) return;
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.set("cert", firstVisibleRecordCert.cert_id);
        next.delete("page");
        return next;
      },
      { replace: true },
    );
  }, [defaultCertForbidden, firstVisibleRecordCert, setParams]);

  const defaultViewRole = effectiveViewRole(zone, "");
  const canEditDefaultView =
    hasDefaultView && canEdit && (defaultViewRole === "editor" || defaultViewRole === "zone_admin");

  const isRecordSelfService =
    cert?.scope === "record" && Boolean(zone.dns01_enabled) && canEditDefaultView;
  const hasManagePermission = canManageCertificates || isRecordSelfService;
  const canManageThis = !isZoneDisabled && hasManagePermission;
  const canDownloadThis = canDownloadCertificates || hasManagePermission;
  const canCreateRecordCert =
    !isZoneDisabled &&
    (canManageCertificates || (Boolean(zone.dns01_enabled) && canEditDefaultView));

  const effectiveEncrypt = requireEncrypted || encryptDownload;
  const showPqcFormat = supportsPqcEncodingFormat(
    cert?.key_algorithm ? plain(cert.key_algorithm) : null,
  );

  const readDownloadOptions = (): PrivateDownloadOptions | null => {
    if (effectiveEncrypt && downloadPassphrase.length < 12) {
      setDownloadLocalError("Enter an export passphrase of at least 12 characters.");
      return null;
    }
    setDownloadLocalError(undefined);
    return {
      ...(effectiveEncrypt ? { encrypted: true, passphrase: downloadPassphrase } : {}),
      ...(showPqcFormat ? { pqcFormat } : {}),
    };
  };

  const downloadPublicFile = useAction(async (file: ZoneCertArtifactFile) => {
    const content = await api.zoneCertificateFile(zone.name, selectedCertId, file);
    triggerFileDownload(file, content);
    notify(`Downloaded ${file}.`);
  });

  const downloadPrivateKey = useAction(async (opts: PrivateDownloadOptions) => {
    try {
      const content = await api.zoneCertificateFile(zone.name, selectedCertId, "privkey.pem", opts);
      setDownloadPassphrase("");
      triggerFileDownload("privkey.pem", content);
      notify("Downloaded privkey.pem.");
    } catch (error) {
      if (error instanceof ApiError && isProblem(error.problem, "reauth_required")) {
        clearReauthenticated();
        setPendingReauth({ kind: "privkey", opts });
        return;
      }
      throw error;
    }
  });

  const downloadBundle = useAction(async (opts: PrivateDownloadOptions) => {
    try {
      const bundle = await api.zoneCertificateBundle(zone.name, selectedCertId, opts);
      setDownloadPassphrase("");
      triggerJsonDownload(`${plain(zone.name)}-${selectedCertId}-bundle.json`, bundle);
      notify("Downloaded certificate bundle JSON.");
    } catch (error) {
      if (error instanceof ApiError && isProblem(error.problem, "reauth_required")) {
        clearReauthenticated();
        setPendingReauth({ kind: "bundle", opts });
        return;
      }
      throw error;
    }
  });

  const runPrivateDownload = (kind: "privkey" | "bundle", opts: PrivateDownloadOptions) => {
    if (requireReauth && !isRecentlyReauthenticated()) {
      setPendingReauth({ kind, opts });
      return;
    }
    if (kind === "privkey") downloadPrivateKey.run(opts);
    else downloadBundle.run(opts);
  };

  const renew = useAction(async () => {
    const updated = await api.renewZoneCertificate(zone.name, selectedCertId);
    selectedResource.replace(updated);
    listResource.reload();
    historyResource.reload();
    reloadZone();
    notify("Certificate check / renewal triggered.");
  });

  const selectorOptions = useMemo(() => {
    const opts: { value: string; label: string }[] = [];
    if (!defaultForbidden) {
      opts.push({
        value: "default",
        label: `Primary zone wildcard (${plain(zone.name)} + *.${plain(zone.name)})`,
      });
    }
    for (const item of certItems ?? []) {
      if (item.cert_id === "default") continue;
      opts.push({
        value: item.cert_id,
        label: item.record_name
          ? `Record: ${plain(item.record_name)} (${item.cert_id})`
          : `Record: ${item.cert_id}`,
      });
    }
    if (selectedCertId !== "default" && !opts.some((o) => o.value === selectedCertId)) {
      opts.push({ value: selectedCertId, label: selectedCertId });
    }
    return opts;
  }, [certItems, defaultForbidden, selectedCertId, zone.name]);

  if (isIneligible) {
    return (
      <Notice tone="info" title="Certificates are unavailable for this zone">
        <p>
          Automatic and managed TLS certificates are only supported for forward primary zones.
          Reverse zones and secondary zones are ineligible.
        </p>
      </Notice>
    );
  }

  const disabledNotice = isZoneDisabled ? (
    <Notice tone="warning" title="Zone is disabled">
      <p>
        This zone is disabled. Existing certificates and version history remain available in
        read-only mode, while issuing, renewing, uploading, or editing certificates is paused until
        the zone is re-enabled.
      </p>
    </Notice>
  ) : null;

  if (defaultCertForbidden) {
    if (listResource.loading && listResource.data === undefined) {
      return <Loading what="certificates" />;
    }
    if (listResource.error !== undefined && listResource.data === undefined) {
      return (
        <LoadError
          what="certificates"
          error={listResource.error}
          onRetry={() => {
            listResource.reload();
            selectedResource.reload();
          }}
        />
      );
    }
    if (firstVisibleRecordCert !== undefined) {
      return <Loading what="certificate" />;
    }
    return (
      <div className="stack-wide">
        {disabledNotice}
        <div className="toolbar">
          <p className="toolbar-text">
            No per-record TLS certificates are currently visible in your record-rules scope.
          </p>
          {canCreateRecordCert && (
            <Button
              look="primary"
              onPress={() => {
                setCreatingRecordCert(true);
              }}
            >
              New record certificate
            </Button>
          )}
        </div>
        <Notice tone="info" title="Restricted certificate scope (record rules)">
          <p>
            Your account is scoped by record rules and cannot access the primary zone wildcard
            certificate (<code>default</code>).
            {canCreateRecordCert
              ? " Use New record certificate to request a dedicated TLS certificate for a record you can edit."
              : " Ask a zone administrator to enable DNS-01 self-service or create a certificate for your permitted records."}
          </p>
        </Notice>
        {creatingRecordCert && (
          <NewRecordCertDialog
            zoneName={zone.name}
            profiles={profiles}
            zoneKeys={zoneKeys}
            globalKeys={globalKeys}
            algorithmCatalog={algorithmCatalog}
            allowRsa16384={allowRsa16384}
            onCreated={(created) => {
              setCreatingRecordCert(false);
              notify(`Record certificate ${created.cert_id} created.`);
              listResource.reload();
              selectCert(created.cert_id);
            }}
            onClose={() => {
              setCreatingRecordCert(false);
            }}
          />
        )}
      </div>
    );
  }

  if (selectedResource.loading && cert === undefined) {
    return <Loading what="certificate" />;
  }
  if (selectedResource.error !== undefined && cert === undefined) {
    return (
      <LoadError
        what="certificate"
        error={selectedResource.error}
        onRetry={selectedResource.reload}
      />
    );
  }
  if (cert === undefined) return null;

  const zoneText = plain(zone.name);
  const canonicalCertId = cert.cert_id;
  const apiBase =
    typeof window !== "undefined"
      ? `${window.location.origin}/api/v1`
      : "https://dns.example.net/api/v1";
  const serverUrl = apiBase.replace(/\/api\/v1$/, "");
  const certApiPrefix =
    canonicalCertId === "default"
      ? `${apiBase}/zones/${encodeURIComponent(zoneText)}/certificate`
      : `${apiBase}/zones/${encodeURIComponent(zoneText)}/certificates/${encodeURIComponent(canonicalCertId)}`;
  const curlSnippet = `curl -fsSL -H "Authorization: Bearer $UDNS_API_TOKEN" \\\n  ${shellQuote(`${certApiPrefix}/files/fullchain.pem`)} -o fullchain.pem`;
  const pullSnippet = `udns-server cert pull \\\n  --url ${shellQuote(serverUrl)} \\\n  --token "$UDNS_API_TOKEN" \\\n  --zone ${shellQuote(zoneText)} \\\n  --cert ${shellQuote(canonicalCertId)} \\\n  --out ${shellQuote(`/etc/ssl/udns/${zoneText}`)} \\\n  --reload-cmd 'systemctl reload nginx'`;

  const historyItems = historyResource.items;

  return (
    <div className="stack-wide">
      {disabledNotice}
      <div className="toolbar">
        <div className="toolbar-text">
          <SelectField
            label="Certificate"
            value={selectedCertId}
            options={selectorOptions}
            onChange={selectCert}
          />
        </div>
        {canCreateRecordCert && (
          <Button
            look="primary"
            onPress={() => {
              setCreatingRecordCert(true);
            }}
          >
            New record certificate
          </Button>
        )}
      </div>

      <ActionError title="Could not load certificate list" error={listResource.error} />
      <ActionError title="Could not load certificate profiles" error={profilesResource.error} />
      <ActionError
        title="Could not load managed keys"
        error={keysResource.error ?? globalKeysResource.error}
      />

      {/* Status Card */}
      <section className="card stack" aria-labelledby="cert-status-heading">
        <div className="row">
          <h2 id="cert-status-heading">
            {cert.scope === "zone" ? (
              <>Primary zone certificate</>
            ) : (
              <>
                Record certificate{" "}
                <code>
                  <Data value={cert.record_name ?? cert.cert_id} />
                </code>
              </>
            )}
          </h2>
          <CertStatusBadge status={cert.status} />
          <Badge tone="neutral">{cert.mode === "manual" ? "Manual" : "ACME"}</Badge>
          {cert.current_version > 0 && <Badge tone="info">v{cert.current_version}</Badge>}
        </div>

        {cert.last_error !== null && cert.last_error !== undefined && (
          <Notice
            tone={cert.status === "waiting_delegation" ? "warning" : "danger"}
            title={
              cert.last_error_code ? `Status detail (${plain(cert.last_error_code)})` : "Last error"
            }
          >
            <p>
              <Data sentence value={cert.last_error} />
            </p>
          </Notice>
        )}

        <dl className="pairs">
          <div>
            <dt>SANs</dt>
            <dd className="code">
              {cert.sans.length === 0 ? "None" : <DataList values={cert.sans} />}
            </dd>
          </div>
          <div>
            <dt>ACME profile</dt>
            <dd className="code">
              {cert.profile ? <Data value={cert.profile} /> : "Default"}
              {cert.acme_profile ? (
                <>
                  {" "}
                  (
                  <code>
                    <Data value={cert.acme_profile} />
                  </code>
                  )
                </>
              ) : null}
            </dd>
          </div>
          <div>
            <dt>Managed key</dt>
            <dd className="code">
              {cert.key_id ? (
                <>
                  <Data value={cert.key_id} />
                  {cert.key_version ? ` v${String(cert.key_version)}` : ""}
                  {cert.key_is_global ? " (global)" : ""}
                </>
              ) : (
                "Auto-provisioned"
              )}
              {cert.key_algorithm ? (
                <>
                  {" "}
                  · <Data value={cert.key_algorithm} />
                </>
              ) : null}
            </dd>
          </div>
          <div>
            <dt>Issuer</dt>
            <dd>{cert.issuer ? <Data value={cert.issuer} /> : "Not issued yet"}</dd>
          </div>
          <div>
            <dt>Serial</dt>
            <dd className="code">{cert.serial ? <Data value={cert.serial} /> : "—"}</dd>
          </div>
          <div>
            <dt>Valid from</dt>
            <dd>{cert.not_before ? <Time value={cert.not_before} /> : "—"}</dd>
          </div>
          <div>
            <dt>Valid until</dt>
            <dd>{cert.not_after ? <Time value={cert.not_after} /> : "—"}</dd>
          </div>
          <div>
            <dt>ARI renewal window</dt>
            <dd>
              {cert.ari_window ? (
                <>
                  <Time value={cert.ari_window.start} /> – <Time value={cert.ari_window.end} />
                </>
              ) : (
                "None (proportional renewal)"
              )}
            </dd>
          </div>
          <div>
            <dt>Next attempt</dt>
            <dd>{cert.next_attempt_at ? <Time value={cert.next_attempt_at} /> : "—"}</dd>
          </div>
        </dl>

        {canManageThis && (
          <div className="row">
            {cert.mode === "acme" && cert.enabled && (
              <Button
                look="primary"
                isPending={renew.pending}
                onPress={() => {
                  renew.run();
                }}
              >
                Check / Renew now
              </Button>
            )}
            <Button
              onPress={() => {
                setUploading(true);
              }}
            >
              Upload manual certificate
            </Button>
            {cert.current_version > 0 && cert.mode === "acme" && (
              <Button
                look="danger"
                onPress={() => {
                  setRevoking(true);
                }}
              >
                Revoke
              </Button>
            )}
            {cert.version !== null && cert.version !== undefined && (
              <Button
                look="danger"
                onPress={() => {
                  setDeleting(true);
                }}
              >
                Delete certificate
              </Button>
            )}
          </div>
        )}
        <ActionError title="Could not renew certificate" error={renew.error} />
      </section>

      {/* SHA-256 Hashes & Downloads */}
      {cert.current_version > 0 && (
        <section className="card stack" aria-labelledby="cert-downloads-heading">
          <h2 id="cert-downloads-heading">Downloads &amp; SHA-256 hashes</h2>
          <div className="row">
            {PUBLIC_FILES.map((file) => (
              <Button
                key={file}
                small
                isPending={downloadPublicFile.pending}
                onPress={() => {
                  downloadPublicFile.run(file);
                }}
              >
                Download {file}
              </Button>
            ))}
          </div>
          <ActionError
            title="Could not download public artifact"
            error={downloadPublicFile.error}
          />

          {canDownloadThis && (
            <div className="stack">
              <h3>Private key &amp; full bundle</h3>
              <p className="muted">
                {requireReauth
                  ? "Server policy requires confirming your password before downloading private keys."
                  : "Authorized users can download privkey.pem and the full JSON bundle directly without re-entering a password."}
              </p>
              <div className="form-grid">
                {showPqcFormat && (
                  <SelectField
                    label="PQC PKCS#8 format"
                    value={pqcFormat}
                    options={PQC_FORMAT_OPTIONS}
                    onChange={(v) => {
                      setPqcFormat(v as PqcKeyFormat);
                    }}
                  />
                )}
                {!requireEncrypted && (
                  <Checkbox
                    label="Encrypt private key with passphrase (optional)"
                    hint="Leave unchecked to download unencrypted PKCS#8 PEM."
                    checked={encryptDownload}
                    onChange={(checked) => {
                      setEncryptDownload(checked);
                      if (!checked) {
                        setDownloadPassphrase("");
                        setDownloadLocalError(undefined);
                      }
                    }}
                  />
                )}
              </div>
              {effectiveEncrypt && (
                <TextField
                  label={
                    requireEncrypted
                      ? "Export passphrase (required by server policy)"
                      : "Export passphrase"
                  }
                  type="password"
                  autoComplete="new-password"
                  hint="Minimum 12 characters. Sent in X-UDNS-Export-Passphrase."
                  value={downloadPassphrase}
                  onChange={(v) => {
                    setDownloadPassphrase(v);
                    if (downloadLocalError !== undefined) setDownloadLocalError(undefined);
                  }}
                  error={downloadLocalError}
                />
              )}
              <div className="row">
                <Button
                  look="primary"
                  isPending={downloadPrivateKey.pending}
                  onPress={() => {
                    const opts = readDownloadOptions();
                    if (opts === null) return;
                    runPrivateDownload("privkey", opts);
                  }}
                >
                  Download privkey.pem
                </Button>
                <Button
                  isPending={downloadBundle.pending}
                  onPress={() => {
                    const opts = readDownloadOptions();
                    if (opts === null) return;
                    runPrivateDownload("bundle", opts);
                  }}
                >
                  Download bundle JSON
                </Button>
              </div>
              <ActionError
                title="Could not download private key"
                error={downloadPrivateKey.error}
              />
              <ActionError title="Could not download bundle" error={downloadBundle.error} />
            </div>
          )}

          {cert.hashes && (
            <div className="stack-tight">
              <h3>SHA-256 digests</h3>
              <dl className="pairs">
                {HASH_ROWS.map(({ key, label }) => {
                  const val = cert.hashes?.[key];
                  if (!val) return null;
                  return (
                    <div key={key}>
                      <dt>{label}</dt>
                      <dd>
                        <code>{val}</code> <CopyButton what={`${label} SHA-256`} text={val} />
                      </dd>
                    </div>
                  );
                })}
              </dl>
            </div>
          )}
        </section>
      )}

      {/* Configuration Form */}
      {canManageThis && (
        <CertificateConfigForm
          key={`${selectedCertId}:${cert.version ?? "new"}`}
          zoneName={zone.name}
          cert={cert}
          profiles={profiles}
          zoneKeys={zoneKeys}
          globalKeys={globalKeys}
          algorithmCatalog={algorithmCatalog}
          allowRsa16384={allowRsa16384}
          onSaved={(updated) => {
            selectedResource.replace(updated);
            listResource.reload();
            reloadZone();
          }}
          onRead={refreshAll}
        />
      )}

      {/* Version History */}
      <section className="stack" aria-labelledby="cert-history-heading">
        <h2 id="cert-history-heading">Version history</h2>
        <p className="muted">
          Previous certificate versions are retained according to{" "}
          <code>retention.certificates</code> (default 5 years) and stay atomically bound to their
          private key version.
        </p>
        {historyResource.loading && historyItems === undefined ? (
          <Loading what="certificate history" />
        ) : historyResource.error !== undefined && historyItems === undefined ? (
          <LoadError
            what="certificate history"
            error={historyResource.error}
            onRetry={historyResource.reload}
          />
        ) : historyItems !== undefined && historyResource.totalCount === 0 && historyPage === 1 ? (
          <p className="muted">No issued certificate versions yet.</p>
        ) : historyItems !== undefined ? (
          <>
            {historyItems.length === 0 ? (
              <p className="muted">This page has no certificate versions.</p>
            ) : (
              <Table
                label="Certificate version history"
                columns={["Version", "Mode", "Key", "Issuer", "Valid until", "Status", "Actions"]}
              >
                <VirtualRows
                  items={historyItems}
                  enabled={historyPerPage === "all"}
                  colSpan={7}
                  renderRow={(v) => (
                    <Row key={v.version}>
                      <HeaderCell className="code">v{v.version}</HeaderCell>
                      <Cell label="Mode">{v.mode}</Cell>
                      <Cell label="Key" className="code">
                        {v.key_id} v{v.key_version} (<Data value={v.key_algorithm} />)
                      </Cell>
                      <Cell label="Issuer">
                        <Data value={v.issuer} />
                      </Cell>
                      <Cell label="Valid until">
                        {v.not_after ? <Time value={v.not_after} /> : "—"}
                      </Cell>
                      <Cell label="Status">
                        {v.revoked_at ? (
                          <Badge tone="danger">
                            Revoked{v.revocation_reason ? ` (${plain(v.revocation_reason)})` : ""}
                          </Badge>
                        ) : v.version === cert.current_version ? (
                          <Badge tone="ok">Current</Badge>
                        ) : (
                          <Badge tone="neutral">Historical</Badge>
                        )}
                      </Cell>
                      <Cell className="cell-actions">
                        <Button
                          small
                          aria-label={`Inspect version ${String(v.version)}`}
                          onPress={() => {
                            setInspectingVersion(v.version);
                          }}
                        >
                          Inspect
                        </Button>
                      </Cell>
                    </Row>
                  )}
                />
              </Table>
            )}
            <PaginationBar
              what="certificate versions"
              singular="certificate version"
              shownCount={historyItems.length}
              totalCount={historyResource.totalCount}
              page={historyPage}
              perPage={historyPerPage}
              totalPages={historyResource.totalPages}
              truncated={historyResource.truncated}
              loading={historyResource.loading}
              onPageChange={setHistoryPage}
              onPerPageChange={setHistoryPerPage}
              onSwitchToPaginated={() => {
                setHistoryPerPage(50);
              }}
            />
          </>
        ) : null}
      </section>

      {/* Snippets */}
      <section className="card stack" aria-labelledby="cert-snippets-heading">
        <h2 id="cert-snippets-heading">Automation snippets</h2>
        <div className="stack-tight">
          <div className="row">
            <h3>CLI pull (recommended)</h3>
            <CopyButton what="udns-server cert pull command" text={pullSnippet} />
          </div>
          <pre className="pem-box" tabIndex={0}>
            <code>{pullSnippet}</code>
          </pre>
        </div>
        <div className="stack-tight">
          <div className="row">
            <h3>curl download</h3>
            <CopyButton what="curl command" text={curlSnippet} />
          </div>
          <pre className="pem-box" tabIndex={0}>
            <code>{curlSnippet}</code>
          </pre>
        </div>
      </section>

      {creatingRecordCert && (
        <NewRecordCertDialog
          zoneName={zone.name}
          profiles={profiles}
          zoneKeys={zoneKeys}
          globalKeys={globalKeys}
          algorithmCatalog={algorithmCatalog}
          allowRsa16384={allowRsa16384}
          onCreated={(created) => {
            setCreatingRecordCert(false);
            notify(`Record certificate ${created.cert_id} created.`);
            listResource.reload();
            selectCert(created.cert_id);
          }}
          onClose={() => {
            setCreatingRecordCert(false);
          }}
        />
      )}

      {uploading && (
        <UploadManualCertDialog
          zoneName={zone.name}
          cert={cert}
          zoneKeys={zoneKeys}
          globalKeys={globalKeys}
          onUploaded={(updated) => {
            setUploading(false);
            selectedResource.replace(updated);
            listResource.reload();
            historyResource.reload();
            reloadZone();
            notify("Manual certificate uploaded and activated.");
          }}
          onClose={() => {
            setUploading(false);
          }}
          onRead={refreshAll}
        />
      )}

      {revoking && (
        <RevokeCertDialog
          zoneName={zone.name}
          certId={selectedCertId}
          onRevoked={(updated) => {
            setRevoking(false);
            selectedResource.replace(updated);
            listResource.reload();
            historyResource.reload();
            reloadZone();
            notify("Certificate revoked.");
          }}
          onClose={() => {
            setRevoking(false);
          }}
        />
      )}

      {deleting && (
        <DeleteCertDialog
          zoneName={zone.name}
          cert={cert}
          onDeleted={() => {
            setDeleting(false);
            notify(`Certificate ${cert.cert_id} deleted.`);
            if (selectedCertId !== "default") {
              const fallback = defaultForbidden
                ? (certItems ?? []).find(
                    (c) => c.cert_id !== cert.cert_id && c.cert_id !== "default",
                  )?.cert_id
                : "default";
              selectCert(fallback ?? "default");
            }
            refreshAll();
          }}
          onClose={() => {
            setDeleting(false);
          }}
        />
      )}

      {inspectingVersion !== null && (
        <CertVersionDialog
          zoneName={zone.name}
          certId={selectedCertId}
          version={inspectingVersion}
          canDownloadPrivate={canDownloadThis}
          requireReauth={requireReauth}
          requireEncrypted={requireEncrypted}
          onClose={() => {
            setInspectingVersion(null);
          }}
        />
      )}

      {pendingReauth !== null && (
        <ReauthDialog
          reason="Server policy requires confirming your current password before downloading a private key."
          onAuthenticated={() => {
            const next = pendingReauth;
            setPendingReauth(null);
            if (next.kind === "privkey") downloadPrivateKey.run(next.opts);
            else downloadBundle.run(next.opts);
          }}
          onClose={() => {
            setPendingReauth(null);
            setDownloadPassphrase("");
          }}
        />
      )}
    </div>
  );
}

function CertificateConfigForm({
  zoneName,
  cert,
  profiles,
  zoneKeys,
  globalKeys,
  algorithmCatalog,
  allowRsa16384,
  onSaved,
  onRead,
}: {
  zoneName: ZoneCertificate["zone"];
  cert: ZoneCertificate;
  profiles: readonly ZoneCertProfileInfo[];
  zoneKeys: readonly ManagedKey[];
  globalKeys: readonly ManagedKey[];
  algorithmCatalog: readonly AlgorithmOption[];
  allowRsa16384: boolean;
  onSaved: (updated: ZoneCertificate) => void;
  onRead: () => void;
}) {
  const notify = useNotify();
  const [enabled, setEnabled] = useState(cert.enabled);
  const [dns01Enabled, setDns01Enabled] = useState(cert.dns01_enabled);
  const [includeApex, setIncludeApex] = useState(cert.include_apex);
  const [includeWildcard, setIncludeWildcard] = useState(cert.include_wildcard);
  const [extraSans, setExtraSans] = useState(() =>
    (cert.extra_sans ?? []).map((s) => plain(s)).join("\n"),
  );
  const [profile, setProfile] = useState(() => (cert.profile ? plain(cert.profile) : ""));
  const [acmeProfile, setAcmeProfile] = useState(() =>
    cert.acme_profile ? plain(cert.acme_profile) : "",
  );
  const [keyChoice, setKeyChoice] = useState(() =>
    encodeKeyChoice(cert.key_id ? plain(cert.key_id) : "", Boolean(cert.key_is_global)),
  );
  const [keyAlgorithm, setKeyAlgorithm] = useState(() =>
    cert.key_algorithm ? plain(cert.key_algorithm) : "auto",
  );
  const [rotateOnRenew, setRotateOnRenew] = useState(cert.rotate_on_renew);

  const save = useAction(async (body: ConfigureZoneCertRequest) => {
    const updated = await api.configureZoneCertificate(
      zoneName,
      cert.cert_id,
      body,
      cert.version ?? undefined,
    );
    onSaved(updated);
    notify("Certificate configuration saved.");
  });

  const profileOptions = [
    { value: "", label: "Server default profile" },
    ...profiles.map((p) => ({
      value: p.name,
      label: `${p.name}${p.pqc_leaf_supported ? " (PQC supported)" : ""}`,
    })),
  ];
  const keyOptions = buildManagedKeyOptions(
    "Auto (default managed key)",
    zoneKeys,
    globalKeys,
    cert.key_id ? { keyId: plain(cert.key_id), isGlobal: Boolean(cert.key_is_global) } : undefined,
  );
  const algOptions = [
    { value: "auto", label: "Auto (ECDSA P-384 for WebPKI, ML-DSA-65 for PQC CAs)" },
    ...signingAlgorithms(allowRsa16384, algorithmCatalog).map((a) => ({
      value: a.algorithm,
      label: `${a.algorithm} (${a.family}${a.post_quantum ? ", PQC" : ""})`,
    })),
  ];

  const problem = (field: string) => fieldError(save.error, field);

  return (
    <section className="card stack" aria-labelledby="cert-config-heading">
      <h2 id="cert-config-heading">Configuration</h2>
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          const parsedExtra = extraSans
            .split(/[\s,]+/)
            .map((s) => s.trim())
            .filter((s) => s !== "");
          const { keyId: selectedKeyId, isGlobal: selectedKeyIsGlobal } =
            decodeKeyChoice(keyChoice);
          const payload: ConfigureZoneCertRequest = {
            enabled,
            ...(cert.scope === "zone" ? { dns01_enabled: dns01Enabled } : {}),
            ...(cert.scope === "zone"
              ? { include_apex: includeApex, include_wildcard: includeWildcard }
              : {}),
            extra_sans: parsedExtra,
            ...(profile !== "" ? { profile } : {}),
            acme_profile: acmeProfile.trim() === "" ? null : acmeProfile.trim(),
            ...(selectedKeyId !== ""
              ? { key_id: selectedKeyId, key_is_global: selectedKeyIsGlobal }
              : {}),
            key_algorithm: keyAlgorithm,
            rotate_on_renew: rotateOnRenew,
          };
          save.run(payload);
        }}
      >
        <div className="form-grid">
          <Checkbox label="Enable automatic certificate" checked={enabled} onChange={setEnabled} />
          {cert.scope === "zone" && (
            <Checkbox
              label="Enable DNS-01 per-record self-service"
              hint="Allows record editors on @default to request dedicated TLS certificates for records they can edit."
              checked={dns01Enabled}
              onChange={setDns01Enabled}
            />
          )}
          {cert.scope === "zone" && (
            <>
              <Checkbox label="Include zone apex" checked={includeApex} onChange={setIncludeApex} />
              <Checkbox
                label="Include wildcard (*.zone)"
                checked={includeWildcard}
                onChange={setIncludeWildcard}
              />
            </>
          )}
          <Checkbox
            label="Rotate private key on each renewal"
            hint="Default off (reuses the same managed key version unless rotated manually or required by CA)."
            checked={rotateOnRenew}
            onChange={setRotateOnRenew}
          />
        </div>
        <div className="form-grid">
          <SelectField
            label="ACME provider profile"
            value={profile}
            options={profileOptions}
            onChange={setProfile}
            error={problem("profile")}
          />
          <TextField
            code
            label="ACME CA profile (optional)"
            placeholder="classic, tlsserver, shortlived"
            value={acmeProfile}
            onChange={setAcmeProfile}
            error={problem("acme_profile")}
          />
          <SelectField
            label="Bound managed key"
            value={keyChoice}
            options={keyOptions}
            onChange={setKeyChoice}
            error={problem("key_id")}
          />
          <SelectField
            label="Key algorithm"
            value={keyAlgorithm}
            options={algOptions}
            onChange={setKeyAlgorithm}
            error={problem("algorithm")}
          />
        </div>
        <TextAreaField
          label="Extra SANs (optional)"
          rows={2}
          placeholder={`*.api.${plain(zoneName)}`}
          hint="Additional FQDNs or wildcards belonging to this zone, one per line."
          value={extraSans}
          onChange={setExtraSans}
          error={problem("sans")}
        />
        <ChangeError
          title="Could not save certificate configuration"
          change={save}
          advice="Reload the certificate state before trying again."
          onRead={onRead}
        />
        <div className="row">
          <Button type="submit" look="primary" isPending={save.pending}>
            Save certificate settings
          </Button>
        </div>
      </form>
    </section>
  );
}

function NewRecordCertDialog({
  zoneName,
  profiles,
  zoneKeys,
  globalKeys,
  algorithmCatalog,
  allowRsa16384,
  onCreated,
  onClose,
}: {
  zoneName: ZoneCertificate["zone"];
  profiles: readonly ZoneCertProfileInfo[];
  zoneKeys: readonly ManagedKey[];
  globalKeys: readonly ManagedKey[];
  algorithmCatalog: readonly AlgorithmOption[];
  allowRsa16384: boolean;
  onCreated: (cert: ZoneCertificate) => void;
  onClose: () => void;
}) {
  const [recordName, setRecordName] = useState("");
  const [certId, setCertId] = useState("");
  const [profile, setProfile] = useState("");
  const [keyChoice, setKeyChoice] = useState("");
  const [keyAlgorithm, setKeyAlgorithm] = useState("auto");
  const [rotateOnRenew, setRotateOnRenew] = useState(false);
  const [localError, setLocalError] = useState<string>();

  const create = useAction(async (body: CreateRecordCertRequest) => {
    const created = await api.createRecordCertificate(zoneName, body);
    onCreated(created);
  });

  const problem = (field: string) => fieldError(create.error, field);

  return (
    <Dialog title="New record certificate" onClose={onClose}>
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          const trimmed = recordName.trim();
          if (trimmed === "") {
            setLocalError("Enter a record hostname inside this zone.");
            return;
          }
          setLocalError(undefined);
          const { keyId: selectedKeyId, isGlobal: selectedKeyIsGlobal } =
            decodeKeyChoice(keyChoice);
          create.run({
            record_name: trimmed,
            ...(certId.trim() !== "" ? { cert_id: certId.trim() } : {}),
            mode: "acme",
            enabled: true,
            ...(profile !== "" ? { profile } : {}),
            ...(selectedKeyId !== ""
              ? { key_id: selectedKeyId, key_is_global: selectedKeyIsGlobal }
              : {}),
            ...(keyAlgorithm !== "auto" ? { key_algorithm: keyAlgorithm } : {}),
            rotate_on_renew: rotateOnRenew,
          });
        }}
      >
        <TextField
          code
          autoFocus
          label="Record name"
          placeholder={`mail.${plain(zoneName)}`}
          hint="Relative label or full FQDN within this zone."
          value={recordName}
          onChange={(v) => {
            setRecordName(v);
            if (localError !== undefined) setLocalError(undefined);
          }}
          error={localError ?? problem("record_name")}
        />
        <TextField
          code
          label="Certificate ID (optional)"
          placeholder="mail"
          hint="Optional slug identifier. Derived from the record label when omitted."
          value={certId}
          onChange={setCertId}
          error={problem("cert_id")}
        />
        <SelectField
          label="ACME profile"
          value={profile}
          options={[
            { value: "", label: "Server default profile" },
            ...profiles.map((p) => ({ value: p.name, label: p.name })),
          ]}
          onChange={setProfile}
          error={problem("profile")}
        />
        <SelectField
          label="Managed key"
          value={keyChoice}
          options={buildManagedKeyOptions("Auto (default managed key)", zoneKeys, globalKeys)}
          onChange={setKeyChoice}
        />
        <SelectField
          label="Key algorithm"
          value={keyAlgorithm}
          options={[
            { value: "auto", label: "Auto" },
            ...signingAlgorithms(allowRsa16384, algorithmCatalog).map((a) => ({
              value: a.algorithm,
              label: `${a.algorithm} (${a.family})`,
            })),
          ]}
          onChange={setKeyAlgorithm}
        />
        <Checkbox
          label="Rotate private key on each renewal"
          checked={rotateOnRenew}
          onChange={setRotateOnRenew}
        />
        <ActionError title="Could not create record certificate" error={create.error} />
        <div className="dialog-actions">
          <Button onPress={onClose}>Cancel</Button>
          <Button type="submit" look="primary" isPending={create.pending}>
            Create certificate
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function UploadManualCertDialog({
  zoneName,
  cert,
  zoneKeys,
  globalKeys,
  onUploaded,
  onClose,
  onRead,
}: {
  zoneName: ZoneCertificate["zone"];
  cert: ZoneCertificate;
  zoneKeys: readonly ManagedKey[];
  globalKeys: readonly ManagedKey[];
  onUploaded: (updated: ZoneCertificate) => void;
  onClose: () => void;
  onRead: () => void;
}) {
  const certFileId = useId();
  const keyFileId = useId();
  const [certPem, setCertPem] = useState("");
  const [privateKeyPem, setPrivateKeyPem] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [keyChoice, setKeyChoice] = useState(() =>
    encodeKeyChoice(cert.key_id ? plain(cert.key_id) : "", Boolean(cert.key_is_global)),
  );
  const [allowExpired, setAllowExpired] = useState(false);
  const [localError, setLocalError] = useState<string>();

  useEffect(() => {
    return () => {
      setPrivateKeyPem("");
      setPassphrase("");
    };
  }, []);

  const upload = useAction(async () => {
    const trimmedCert = certPem.trim();
    if (trimmedCert === "") {
      setLocalError("Paste or load a PEM certificate chain.");
      return;
    }
    setLocalError(undefined);
    const trimmedKey = privateKeyPem.trim();
    const pass = passphrase;
    setPassphrase("");
    const { keyId: selectedKeyId, isGlobal: selectedKeyIsGlobal } = decodeKeyChoice(keyChoice);
    const updated = await api.uploadZoneCertificate(
      zoneName,
      cert.cert_id,
      {
        cert_pem: trimmedCert,
        ...(trimmedKey !== "" ? { private_key_pem: trimmedKey } : {}),
        ...(pass !== "" ? { passphrase: pass } : {}),
        ...(selectedKeyId !== ""
          ? { key_id: selectedKeyId, key_is_global: selectedKeyIsGlobal }
          : {}),
        ...(allowExpired ? { allow_expired: true } : {}),
      },
      cert.version ?? undefined,
    );
    setPrivateKeyPem("");
    onUploaded(updated);
  });

  const problem = (field: string) => fieldError(upload.error, field);
  const keyOptions = buildManagedKeyOptions(
    "Auto-match vault key",
    zoneKeys,
    globalKeys,
    cert.key_id ? { keyId: plain(cert.key_id), isGlobal: Boolean(cert.key_is_global) } : undefined,
  );

  return (
    <Dialog title="Upload manual certificate" wide onClose={onClose}>
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          upload.run();
        }}
      >
        <p className="muted">
          Upload an externally issued certificate chain (short-lived or 1+ year commercial). Omit
          the private key to match an existing managed key in the vault automatically.
        </p>
        <div className="form-grid">
          <div className="field">
            <label htmlFor={certFileId}>Load certificate chain (.pem/.crt)</label>
            <input
              id={certFileId}
              type="file"
              className="input"
              accept=".pem,.crt,.cer,.txt"
              onChange={(e) => {
                const file = e.currentTarget.files?.[0];
                if (!file) return;
                void file.text().then((txt) => {
                  setCertPem(txt);
                  setLocalError(undefined);
                });
              }}
            />
          </div>
          <div className="field">
            <label htmlFor={keyFileId}>Load private key (optional .pem/.key)</label>
            <input
              id={keyFileId}
              type="file"
              className="input"
              accept=".pem,.key,.txt"
              onChange={(e) => {
                const file = e.currentTarget.files?.[0];
                if (!file) return;
                void file.text().then((txt) => {
                  setPrivateKeyPem(txt);
                });
              }}
            />
          </div>
        </div>
        <TextAreaField
          autoFocus
          label="Certificate chain (PEM)"
          rows={5}
          value={certPem}
          onChange={(v) => {
            setCertPem(v);
            if (localError !== undefined) setLocalError(undefined);
          }}
          error={localError ?? problem("cert_pem")}
        />
        <TextAreaField
          label="Private key (optional PEM)"
          rows={4}
          hint="Leave blank to match against an existing managed key in this zone."
          value={privateKeyPem}
          onChange={setPrivateKeyPem}
          error={problem("private_key_pem")}
        />
        <div className="form-grid">
          <TextField
            label="Private key passphrase (optional)"
            type="password"
            autoComplete="off"
            value={passphrase}
            onChange={setPassphrase}
            error={problem("passphrase")}
          />
          <SelectField
            label="Target managed key (optional)"
            value={keyChoice}
            options={keyOptions}
            onChange={setKeyChoice}
          />
        </div>
        <Checkbox
          label="Allow expired certificate (historical archival)"
          checked={allowExpired}
          onChange={setAllowExpired}
        />
        <ChangeError
          title="Could not upload certificate"
          change={upload}
          advice="Reload the certificate to check its current state."
          onRead={onRead}
        />
        <div className="dialog-actions">
          <Button onPress={onClose}>Cancel</Button>
          <Button type="submit" look="primary" isPending={upload.pending}>
            Upload certificate
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function RevokeCertDialog({
  zoneName,
  certId,
  onRevoked,
  onClose,
}: {
  zoneName: ZoneCertificate["zone"];
  certId: string;
  onRevoked: (updated: ZoneCertificate) => void;
  onClose: () => void;
}) {
  const [reason, setReason] = useState<RevocationReason>("unspecified");
  const [reissue, setReissue] = useState(true);

  const revoke = useAction(async () => {
    const updated = await api.revokeZoneCertificate(zoneName, certId, { reason, reissue });
    onRevoked(updated);
  });

  return (
    <Dialog title="Revoke certificate" onClose={onClose}>
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          revoke.run();
        }}
      >
        <Notice tone="warning" title="Permanent CA revocation">
          <p>
            Revoking sends RFC 8555 <code>revokeCert</code> to the CA. Enable{" "}
            <strong>Reissue immediately</strong> to rotate and obtain a replacement certificate
            right away.
          </p>
        </Notice>
        <SelectField
          label="RFC 5280 revocation reason"
          value={reason}
          options={REVOCATION_REASONS}
          onChange={(v) => {
            setReason(v as RevocationReason);
          }}
        />
        <Checkbox
          label="Reissue replacement certificate immediately"
          checked={reissue}
          onChange={setReissue}
        />
        <ActionError title="Could not revoke certificate" error={revoke.error} />
        <div className="dialog-actions">
          <Button onPress={onClose}>Cancel</Button>
          <Button type="submit" look="danger" isPending={revoke.pending}>
            Revoke certificate
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function DeleteCertDialog({
  zoneName,
  cert,
  onDeleted,
  onClose,
}: {
  zoneName: ZoneCertificate["zone"];
  cert: ZoneCertificate;
  onDeleted: () => void;
  onClose: () => void;
}) {
  const [keepHistory, setKeepHistory] = useState(true);
  const del = useAction(async () => {
    await api.deleteZoneCertificate(zoneName, cert.cert_id, {
      keepHistory,
      version: cert.version ?? null,
    });
    onDeleted();
  });

  return (
    <Dialog title="Delete certificate" onClose={onClose}>
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          del.run();
        }}
      >
        <p>
          Remove active certificate configuration <code>{cert.cert_id}</code> from{" "}
          <code>
            <Data value={zoneName} />
          </code>
          ?
        </p>
        <Checkbox
          label="Keep historical certificate versions"
          hint="Preserves previously issued versions until retention.certificates expires."
          checked={keepHistory}
          onChange={setKeepHistory}
        />
        <ActionError title="Could not delete certificate" error={del.error} />
        <div className="dialog-actions">
          <Button onPress={onClose}>Cancel</Button>
          <Button type="submit" look="danger" isPending={del.pending}>
            Delete certificate
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function CertVersionDialog({
  zoneName,
  certId,
  version,
  canDownloadPrivate,
  requireReauth,
  requireEncrypted,
  onClose,
}: {
  zoneName: ZoneCertificate["zone"];
  certId: string;
  version: number;
  canDownloadPrivate: boolean;
  requireReauth: boolean;
  requireEncrypted: boolean;
  onClose: () => void;
}) {
  const { isRecentlyReauthenticated, clearReauthenticated } = useSession();
  const notify = useNotify();
  const resource = useResource(
    `zone-cert-ver/${keyOf(zoneName)}/${certId}/${String(version)}`,
    (signal) => api.zoneCertificateVersion(zoneName, certId, version, { signal }),
  );
  const [encryptDownload, setEncryptDownload] = useState(false);
  const [passphrase, setPassphrase] = useState("");
  const [pqcFormat, setPqcFormat] = useState<PqcKeyFormat>("seed");
  const [localError, setLocalError] = useState<string>();
  const [needsReauth, setNeedsReauth] = useState(false);

  const v = resource.data;
  const effectiveEncrypt = requireEncrypted || encryptDownload;
  const showPqcFormat = supportsPqcEncodingFormat(v?.key_algorithm ? plain(v.key_algorithm) : null);

  useEffect(() => {
    return () => {
      setPassphrase("");
    };
  }, []);

  const fetchPrivate = useAction(async () => {
    if (effectiveEncrypt && passphrase.length < 12) {
      setLocalError("Enter an export passphrase of at least 12 characters.");
      return;
    }
    setLocalError(undefined);
    try {
      const detail: ZoneCertificateVersionDetail = await api.zoneCertificateVersion(
        zoneName,
        certId,
        version,
        {
          includePrivate: true,
          ...(effectiveEncrypt ? { encrypted: true, passphrase } : {}),
          ...(showPqcFormat ? { pqcFormat } : {}),
        },
      );
      setPassphrase("");
      if (detail.private_key) {
        triggerFileDownload(`privkey-v${String(version)}.pem`, detail.private_key);
        notify(`Downloaded privkey-v${String(version)}.pem.`);
      }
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
        reason="Server policy requires confirming your password to download a historical private key."
        onAuthenticated={() => {
          setNeedsReauth(false);
          fetchPrivate.run();
        }}
        onClose={() => {
          setNeedsReauth(false);
          setPassphrase("");
        }}
      />
    );
  }

  return (
    <Dialog title={`Certificate version v${String(version)}`} wide onClose={onClose}>
      {resource.loading && v === undefined ? (
        <Loading what="certificate version" />
      ) : resource.error !== undefined && v === undefined ? (
        <LoadError what="certificate version" error={resource.error} onRetry={resource.reload} />
      ) : v !== undefined ? (
        <div className="stack">
          <dl className="pairs">
            <div>
              <dt>Issuer</dt>
              <dd>
                <Data value={v.issuer} />
              </dd>
            </div>
            <div>
              <dt>Serial</dt>
              <dd className="code">
                <Data value={v.serial} />
              </dd>
            </div>
            <div>
              <dt>Key</dt>
              <dd className="code">
                {v.key_id} v{v.key_version} (<Data value={v.key_algorithm} />)
              </dd>
            </div>
            <div>
              <dt>SANs</dt>
              <dd className="code">
                <DataList values={v.sans} />
              </dd>
            </div>
          </dl>
          <div className="row">
            <Button
              small
              onPress={() => {
                triggerFileDownload(`cert-v${String(version)}.pem`, v.certificate);
                notify(`Downloaded cert-v${String(version)}.pem.`);
              }}
            >
              Download cert.pem
            </Button>
            <Button
              small
              onPress={() => {
                triggerFileDownload(`fullchain-v${String(version)}.pem`, v.fullchain);
                notify(`Downloaded fullchain-v${String(version)}.pem.`);
              }}
            >
              Download fullchain.pem
            </Button>
            <Button
              small
              onPress={() => {
                triggerFileDownload(`pubkey-v${String(version)}.pem`, v.public_key);
                notify(`Downloaded pubkey-v${String(version)}.pem.`);
              }}
            >
              Download pubkey.pem
            </Button>
            <Button
              small
              onPress={() => {
                triggerFileDownload(`SHA256SUMS-v${String(version)}`, v.sha256sums);
                notify(`Downloaded SHA256SUMS-v${String(version)}.`);
              }}
            >
              Download SHA256SUMS
            </Button>
          </div>
          {canDownloadPrivate && (
            <div className="stack-tight">
              <div className="form-grid">
                {showPqcFormat && (
                  <SelectField
                    label="PQC PKCS#8 format"
                    value={pqcFormat}
                    options={PQC_FORMAT_OPTIONS}
                    onChange={(val) => {
                      setPqcFormat(val as PqcKeyFormat);
                    }}
                  />
                )}
                {!requireEncrypted && (
                  <Checkbox
                    label="Encrypt private key with passphrase (optional)"
                    hint="Leave unchecked to download unencrypted PKCS#8 PEM."
                    checked={encryptDownload}
                    onChange={(checked) => {
                      setEncryptDownload(checked);
                      if (!checked) {
                        setPassphrase("");
                        setLocalError(undefined);
                      }
                    }}
                  />
                )}
              </div>
              {effectiveEncrypt && (
                <TextField
                  label={requireEncrypted ? "Export passphrase (required)" : "Export passphrase"}
                  type="password"
                  autoComplete="new-password"
                  hint="Minimum 12 characters."
                  value={passphrase}
                  onChange={(val) => {
                    setPassphrase(val);
                    if (localError !== undefined) setLocalError(undefined);
                  }}
                  error={localError}
                />
              )}
              <div>
                <Button
                  small
                  look="primary"
                  isPending={fetchPrivate.pending}
                  onPress={() => {
                    if (effectiveEncrypt && passphrase.length < 12) {
                      setLocalError("Enter an export passphrase of at least 12 characters.");
                      return;
                    }
                    setLocalError(undefined);
                    if (requireReauth && !isRecentlyReauthenticated()) {
                      setNeedsReauth(true);
                      return;
                    }
                    fetchPrivate.run();
                  }}
                >
                  Download bound privkey.pem (v{version})
                </Button>
              </div>
              <ActionError
                title="Could not download historical private key"
                error={fetchPrivate.error}
              />
            </div>
          )}
          <div className="dialog-actions">
            <Button look="primary" onPress={onClose}>
              Close
            </Button>
          </div>
        </div>
      ) : null}
    </Dialog>
  );
}
