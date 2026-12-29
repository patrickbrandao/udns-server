import { useMemo, useState } from "react";
import { Link } from "react-router";
import { api } from "../../api/client";
import type { DnssecKeyInventoryItem, Zone } from "../../api/types";
import { usePages } from "../../hooks/usePages";
import { useResource } from "../../hooks/useResource";
import { zoneCapabilities } from "../../layout/access";
import { useAccount } from "../../session/context";
import { Loading, PagesView, ResourceView } from "../../ui/Async";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Data } from "../../ui/Data";
import { Dialog } from "../../ui/Dialog";
import { SelectField } from "../../ui/fields";
import { Notice } from "../../ui/Notice";
import { useNotify } from "../../ui/notifications";
import { Cell, HeaderCell, Row, Table } from "../../ui/Table";
import { Time } from "../../ui/Timestamp";
import { addressPart, keyOf, plain, raw, type Untrusted } from "../../untrusted";
import { loadAllZones, useKeysSummary } from "./context";
import {
  dnssecAlgorithmLabels,
  DnssecExportDialog,
  DnssecImportDialog,
  PrivateStatusBadge,
} from "./DnssecKeyDialogs";

const roleLabels: Record<DnssecKeyInventoryItem["role"], string> = {
  active: "Active",
  incoming: "Incoming",
  outgoing: "Outgoing",
  spare: "Spare",
};

const dsStateLabels: Record<DnssecKeyInventoryItem["ds_state"], string> = {
  published: "Published",
  unpublished: "Unpublished",
  removed: "Removed",
};

/** Global inventory of DNSSEC keys across all zones visible to the account (specs/020). */
export function DnssecKeysInventoryPage() {
  const account = useAccount();
  const { summary, reloadSummary } = useKeysSummary();
  const notify = useNotify();
  const pages = usePages("keys/dnssec", (cursor, signal) => api.allDnssecKeys("", cursor, signal));
  const zonesResource = useResource("keys/dnssec-zones", loadAllZones);
  const [importing, setImporting] = useState(false);
  const [importZone, setImportZone] = useState<Untrusted>();
  const [exporting, setExporting] = useState<DnssecKeyInventoryItem>();

  const manageableZones = useMemo(
    () =>
      (zonesResource.data ?? []).filter(
        (z) => z.kind === "primary" && zoneCapabilities(z).manage_dnssec,
      ),
    [zonesResource.data],
  );
  const eligibleImportZones = useMemo(
    () => manageableZones.filter((z) => z.dnssec === "unsigned" || z.dnssec === "active"),
    [manageableZones],
  );
  const manageableSet = useMemo(
    () => new Set(manageableZones.map((z) => raw(z.name))),
    [manageableZones],
  );

  const canManageZoneDnssec = (zone: Untrusted) =>
    account.administrator || manageableSet.has(raw(zone));
  if (zonesResource.data === undefined && zonesResource.loading && pages.error === undefined) {
    return <Loading what="DNSSEC keys" />;
  }

  return (
    <div className="stack">
      <div className="toolbar">
        <p className="toolbar-text">
          Public metadata of DNSSEC keys across your visible zones ({summary.dnssec.keys}{" "}
          {summary.dnssec.keys === 1 ? "key" : "keys"} in {summary.dnssec.zones}{" "}
          {summary.dnssec.zones === 1 ? "zone" : "zones"}).
        </p>
        {manageableZones.length > 0 && (
          <Button
            look="primary"
            onPress={() => {
              setImporting(true);
            }}
          >
            Import DNSSEC key
          </Button>
        )}
      </div>
      {(summary.dnssec.missing_private > 0 || summary.dnssec.lost_private > 0) && (
        <Notice tone="warning" title="Private DNSSEC key material needs attention">
          <p>
            {summary.dnssec.missing_private > 0 &&
              `${String(summary.dnssec.missing_private)} key(s) are missing their private key on this server. `}
            {summary.dnssec.lost_private > 0 &&
              `${String(summary.dnssec.lost_private)} key(s) are marked as permanently lost.`}
          </p>
        </Notice>
      )}
      <PagesView
        what="DNSSEC keys"
        pages={pages}
        empty={<p>No DNSSEC keys exist in your visible zones.</p>}
      >
        {(items) => {
          const hasRowActions = items.some(
            (item) => canManageZoneDnssec(item.zone) && item.private_status === "present",
          );
          return (
            <Table
              label="DNSSEC keys"
              columns={[
                "Zone",
                "Key tag",
                "Algorithm",
                "Role",
                "DS state",
                "Private key",
                "Created",
                ...(hasRowActions ? ["Actions"] : []),
              ]}
            >
              {items.map((item) => (
                <Row key={`${keyOf(item.zone)}-${item.id}`}>
                  <HeaderCell className="code">
                    <Link to={`/zones/${addressPart(item.zone)}/dnssec`}>
                      <Data value={item.zone} />
                    </Link>
                  </HeaderCell>
                  <Cell label="Key tag" className="code">
                    {item.key_tag}
                  </Cell>
                  <Cell label="Algorithm">
                    {item.algorithm} ({dnssecAlgorithmLabels[item.algorithm] ?? "Unknown"}){" "}
                    <span className="muted">{item.key_bits} bits</span>
                  </Cell>
                  <Cell label="Role">{roleLabels[item.role]}</Cell>
                  <Cell label="DS state">
                    <Badge
                      tone={
                        item.ds_state === "published"
                          ? "ok"
                          : item.ds_state === "removed"
                            ? "neutral"
                            : "info"
                      }
                    >
                      {dsStateLabels[item.ds_state]}
                    </Badge>
                  </Cell>
                  <Cell label="Private key">
                    <PrivateStatusBadge status={item.private_status} />
                  </Cell>
                  <Cell label="Created">
                    <Time value={item.created_at} />
                  </Cell>
                  {hasRowActions && (
                    <Cell className="cell-actions">
                      {canManageZoneDnssec(item.zone) && item.private_status === "present" && (
                        <Button
                          small
                          aria-label={`Export DNSSEC key ${String(item.key_tag)} of ${plain(item.zone)}`}
                          onPress={() => {
                            setExporting(item);
                          }}
                        >
                          Export
                        </Button>
                      )}
                    </Cell>
                  )}
                </Row>
              ))}
            </Table>
          );
        }}
      </PagesView>
      {importing && importZone === undefined && (
        <ChooseDnssecZoneDialog
          zones={eligibleImportZones}
          onChoose={(zone) => {
            setImportZone(zone);
          }}
          onClose={() => {
            setImporting(false);
          }}
        />
      )}
      {importing && importZone !== undefined && (
        <LoadedDnssecImportDialog
          zone={importZone}
          onImported={() => {
            setImporting(false);
            setImportZone(undefined);
            notify(
              <>
                DNSSEC key imported for <Data value={importZone} />.
              </>,
            );
            pages.reload();
            zonesResource.reload();
            reloadSummary();
          }}
          onClose={() => {
            setImporting(false);
            setImportZone(undefined);
          }}
        />
      )}
      {exporting !== undefined && (
        <DnssecExportDialog
          zone={exporting.zone}
          keyId={exporting.id}
          keyTag={exporting.key_tag}
          onClose={() => {
            setExporting(undefined);
          }}
        />
      )}
    </div>
  );
}

function ChooseDnssecZoneDialog({
  zones,
  onChoose,
  onClose,
}: {
  zones: readonly Zone[];
  onChoose: (zone: Untrusted) => void;
  onClose: () => void;
}) {
  const [selectedIndex, setSelectedIndex] = useState("0");
  return (
    <Dialog title="Choose zone for DNSSEC key import" onClose={onClose}>
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          const chosen = zones[Number(selectedIndex)];
          if (chosen !== undefined) onChoose(chosen.name);
        }}
      >
        <p>
          Select an unsigned primary zone (for initial migration) or an active signed primary zone
          (for rollover import).
        </p>
        {zones.length === 0 ? (
          <Notice tone="info" title="No eligible primary zones">
            <p>
              None of your manageable primary zones are currently unsigned or active. Finish or
              cancel in-progress DNSSEC transitions before importing a key.
            </p>
          </Notice>
        ) : (
          <SelectField
            label="Zone"
            value={selectedIndex}
            options={zones.map((z, idx) => ({
              value: String(idx),
              label: `${plain(z.name)} (${z.dnssec})`,
            }))}
            onChange={setSelectedIndex}
          />
        )}
        <div className="dialog-actions">
          <Button onPress={onClose}>Cancel</Button>
          <Button type="submit" look="primary" isDisabled={zones.length === 0}>
            Continue
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function LoadedDnssecImportDialog({
  zone,
  onImported,
  onClose,
}: {
  zone: Untrusted;
  onImported: () => void;
  onClose: () => void;
}) {
  const resource = useResource(`dnssec-import/${keyOf(zone)}`, (signal) =>
    api.dnssec(zone, signal),
  );
  if (resource.data !== undefined) {
    return (
      <DnssecImportDialog
        zone={zone}
        dnssecVersion={resource.data.version}
        dnssecState={resource.data.state}
        onImported={onImported}
        onClose={onClose}
        onRead={resource.reload}
      />
    );
  }
  return (
    <Dialog
      title={
        <>
          Import DNSSEC key for <Data value={zone} />
        </>
      }
      onClose={onClose}
    >
      <ResourceView what="the zone DNSSEC state" resource={resource}>
        {() => null}
      </ResourceView>
      <div className="dialog-actions">
        <Button onPress={onClose}>Cancel</Button>
      </div>
    </Dialog>
  );
}
