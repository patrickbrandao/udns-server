import { useState } from "react";
import { Link } from "react-router";
import { api } from "../../api/client";
import type { ZoneCertProfileInfo, ZoneCertStatus } from "../../api/types";
import { useAction } from "../../hooks/useAction";
import { useListPagination, usePaginated } from "../../hooks/useListPagination";
import { useResource } from "../../hooks/useResource";
import { useAccount } from "../../session/context";
import { ActionError, Loading, LoadError } from "../../ui/Async";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { CertStatusBadge } from "../../ui/CertStatusBadge";
import { CopyButton } from "../../ui/CopyButton";
import { Data, DataList } from "../../ui/Data";
import { Dialog } from "../../ui/Dialog";
import { SelectField, TextField } from "../../ui/fields";
import { useNotify } from "../../ui/notifications";
import { PaginationBar } from "../../ui/PaginationBar";
import { Cell, HeaderCell, Row, Table } from "../../ui/Table";
import { Time } from "../../ui/Timestamp";
import { VirtualRows } from "../../ui/VirtualList";
import { addressPart, keyOf, plain } from "../../untrusted";
import { useKeysSummary } from "./context";

const STATUS_FILTER_OPTIONS: readonly { value: ZoneCertStatus | ""; label: string }[] = [
  { value: "", label: "All statuses" },
  { value: "active", label: "Active" },
  { value: "waiting_delegation", label: "Waiting delegation" },
  { value: "issuing", label: "Issuing" },
  { value: "renewing", label: "Renewing" },
  { value: "caa_blocked", label: "CAA blocked" },
  { value: "error", label: "Error" },
  { value: "disabled", label: "Disabled" },
  { value: "paused_record_deleted", label: "Paused (record deleted)" },
];

const ACCOUNT_ALG_OPTIONS = [
  { value: "", label: "Keep current / profile default" },
  { value: "ml-dsa-65", label: "ML-DSA-65 (PQC JWS RFC 9964)" },
  { value: "ml-dsa-44", label: "ML-DSA-44 (PQC JWS RFC 9964)" },
  { value: "ml-dsa-87", label: "ML-DSA-87 (PQC JWS RFC 9964)" },
  { value: "ecdsa-p384", label: "ECDSA P-384 (ES384)" },
  { value: "ecdsa-p256", label: "ECDSA P-256 (ES256)" },
  { value: "rsa-4096", label: "RSA 4096 (RS256)" },
  { value: "ed25519", label: "Ed25519 (EdDSA)" },
] as const;

/** Global inventory of zone/record certificates and shared ACME profiles/accounts (specs/025). */
export function ZoneCertificatesPage() {
  const account = useAccount();
  const { summary, reloadSummary } = useKeysSummary();
  const notify = useNotify();
  const [zoneFilter, setZoneFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState<ZoneCertStatus | "">("");
  const [rollingProfile, setRollingProfile] = useState<ZoneCertProfileInfo | null>(null);
  const { page, perPage, setPage, setPerPage } = useListPagination("zoneCertificates", 100);

  const inventory = usePaginated(
    `keys/zone-certificates/${zoneFilter}/${statusFilter}/${String(page)}/${String(perPage)}`,
    (signal) =>
      api.allZoneCertificates(
        {
          zone: zoneFilter.trim() || undefined,
          status: statusFilter || undefined,
        },
        perPage === "all" ? { perPage: "all" } : { page, perPage },
        signal,
      ),
  );
  const profilesRes = useResource("keys/zone-cert-profiles", (signal) =>
    api.zoneCertProfiles(signal),
  );

  const counts = summary.zone_certificates;
  const items = inventory.items;

  return (
    <div className="stack-wide">
      <div className="toolbar">
        <p className="toolbar-text">
          Automatic and manual TLS certificates across your visible zones
          {counts !== undefined
            ? ` (${String(counts.total)} total: ${String(counts.active)} active, ${String(counts.pending)} pending, ${String(counts.error)} error across ${String(counts.zones)} ${counts.zones === 1 ? "zone" : "zones"})`
            : ""}
          .
        </p>
      </div>

      <div className="inline-form">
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
        <SelectField
          label="Status"
          value={statusFilter}
          options={STATUS_FILTER_OPTIONS}
          onChange={(v) => {
            setStatusFilter(v as ZoneCertStatus | "");
            if (page !== 1) setPage(1);
          }}
        />
      </div>

      {inventory.loading && items === undefined ? (
        <Loading what="zone certificates" />
      ) : inventory.error !== undefined && items === undefined ? (
        <LoadError what="zone certificates" error={inventory.error} onRetry={inventory.reload} />
      ) : items !== undefined && inventory.totalCount === 0 && page === 1 ? (
        <p className="muted">No zone or record certificates match the current filter.</p>
      ) : items !== undefined ? (
        <>
          {items.length === 0 ? (
            <p className="muted">This page has no zone certificates.</p>
          ) : (
            <Table
              label="Zone certificates inventory"
              columns={[
                "Zone",
                "Certificate",
                "Status",
                "Mode",
                "Algorithm",
                "SANs",
                "Valid until",
              ]}
            >
              <VirtualRows
                items={items}
                enabled={perPage === "all"}
                colSpan={7}
                renderRow={(item) => (
                  <Row key={`${keyOf(item.zone)}:${item.cert_id}`}>
                    <HeaderCell className="code">
                      <Link
                        to={`/zones/${addressPart(item.zone)}/certificate${item.cert_id === "default" ? "" : `?cert=${encodeURIComponent(item.cert_id)}`}`}
                      >
                        <Data value={item.zone} />
                      </Link>
                    </HeaderCell>
                    <Cell label="Certificate" className="code">
                      {item.cert_id}
                      {item.scope === "record" && item.record_name ? (
                        <div className="muted">
                          <Data value={item.record_name} />
                        </div>
                      ) : null}
                    </Cell>
                    <Cell label="Status">
                      <CertStatusBadge status={item.status} />
                    </Cell>
                    <Cell label="Mode">
                      <Badge tone="neutral">{item.mode === "manual" ? "Manual" : "ACME"}</Badge>
                    </Cell>
                    <Cell label="Algorithm" className="code">
                      {item.key_algorithm ? <Data value={item.key_algorithm} /> : "auto"}
                    </Cell>
                    <Cell label="SANs" className="code">
                      {item.sans.length === 0 ? "—" : <DataList values={item.sans} />}
                    </Cell>
                    <Cell label="Valid until">
                      {item.not_after ? <Time value={item.not_after} /> : "—"}
                    </Cell>
                  </Row>
                )}
              />
            </Table>
          )}
          <PaginationBar
            what="zone certificates"
            singular="zone certificate"
            shownCount={items.length}
            totalCount={inventory.totalCount}
            page={page}
            perPage={perPage}
            totalPages={inventory.totalPages}
            truncated={inventory.truncated}
            loading={inventory.loading}
            onPageChange={setPage}
            onPerPageChange={setPerPage}
            onSwitchToPaginated={() => {
              setPerPage(100);
            }}
          />
        </>
      ) : null}

      <section className="card stack" aria-labelledby="acme-profiles-heading">
        <h2 id="acme-profiles-heading">ACME provider profiles &amp; shared cluster accounts</h2>
        <p className="muted">
          Shared ACME accounts are encrypted under <code>master.key</code> and replicated via P2P
          sync so any elected node can renew under the same CA registration.
        </p>
        {profilesRes.loading && profilesRes.data === undefined ? (
          <Loading what="ACME profiles" />
        ) : profilesRes.error !== undefined && profilesRes.data === undefined ? (
          <LoadError what="ACME profiles" error={profilesRes.error} onRetry={profilesRes.reload} />
        ) : (profilesRes.data?.profiles.length ?? 0) === 0 ? (
          <p className="muted">No ACME profiles are configured on this server.</p>
        ) : (
          <Table
            label="ACME provider profiles"
            columns={[
              "Profile",
              "Directory",
              "Challenge",
              "Capabilities",
              "Shared account",
              ...(account.administrator ? ["Actions"] : []),
            ]}
          >
            {(profilesRes.data?.profiles ?? []).map((prof) => (
              <Row key={prof.name}>
                <HeaderCell className="code">{prof.name}</HeaderCell>
                <Cell label="Directory" className="code">
                  <Data value={prof.directory} />
                </Cell>
                <Cell label="Challenge" className="code">
                  {prof.challenge_type}
                </Cell>
                <Cell label="Capabilities">
                  <div className="row">
                    {prof.pqc_leaf_supported && <Badge tone="info">PQC leaf</Badge>}
                    {prof.ari_enabled && <Badge tone="ok">ARI</Badge>}
                    {prof.eab_configured && <Badge tone="neutral">EAB</Badge>}
                  </div>
                </Cell>
                <Cell label="Shared account">
                  {prof.account ? (
                    <div className="stack-tight">
                      <span className="code">
                        <Data value={prof.account.algorithm} /> v{prof.account.key_version}
                      </span>
                      {prof.account.thumbprint && (
                        <span>
                          <code>{plain(prof.account.thumbprint).slice(0, 16)}…</code>{" "}
                          <CopyButton
                            what={`${prof.name} ACME thumbprint`}
                            text={prof.account.thumbprint}
                          />
                        </span>
                      )}
                    </div>
                  ) : (
                    <span className="muted">Not registered yet</span>
                  )}
                </Cell>
                {account.administrator && (
                  <Cell className="cell-actions">
                    {prof.account && (
                      <Button
                        small
                        aria-label={`Roll account key for ${prof.name}`}
                        onPress={() => {
                          setRollingProfile(prof);
                        }}
                      >
                        Roll account key
                      </Button>
                    )}
                  </Cell>
                )}
              </Row>
            ))}
          </Table>
        )}
      </section>

      {rollingProfile !== null && (
        <RollZoneAcmeAccountDialog
          profile={rollingProfile}
          onRolled={() => {
            const name = rollingProfile.name;
            setRollingProfile(null);
            profilesRes.reload();
            inventory.reload();
            reloadSummary();
            notify(`Rolled ACME account key for profile ${name}.`);
          }}
          onClose={() => {
            setRollingProfile(null);
          }}
        />
      )}
    </div>
  );
}

function RollZoneAcmeAccountDialog({
  profile,
  onRolled,
  onClose,
}: {
  profile: ZoneCertProfileInfo;
  onRolled: () => void;
  onClose: () => void;
}) {
  const [algorithm, setAlgorithm] = useState("");
  const roll = useAction(async () => {
    await api.rollZoneAcmeAccountKey(profile.name, algorithm !== "" ? { algorithm } : {});
    onRolled();
  });

  return (
    <Dialog title={`Roll ACME account key (${profile.name})`} onClose={onClose}>
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          roll.run();
        }}
      >
        <p>
          Generates a new ACME account private key and submits RFC 8555 <code>keyChange</code> to{" "}
          <code>
            <Data value={profile.directory} />
          </code>
          . The new key is persisted and replicated via P2P sync only after the CA confirms.
        </p>
        <SelectField
          label="New account key algorithm"
          value={algorithm}
          options={ACCOUNT_ALG_OPTIONS}
          onChange={setAlgorithm}
        />
        <ActionError title="Could not roll ACME account key" error={roll.error} />
        <div className="dialog-actions">
          <Button onPress={onClose}>Cancel</Button>
          <Button type="submit" look="primary" isPending={roll.pending}>
            Roll account key
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
