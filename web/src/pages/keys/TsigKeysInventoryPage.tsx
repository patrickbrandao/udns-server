import { useMemo, useState } from "react";
import { Link } from "react-router";
import { api } from "../../api/client";
import type {
  CreatedTsigKey,
  RotatedTsigKey,
  TsigKey,
  TsigKeyInventoryItem,
} from "../../api/types";
import { moment } from "../../hooks/moment";
import { usePages } from "../../hooks/usePages";
import { useResource } from "../../hooks/useResource";
import { zoneCapabilities } from "../../layout/access";
import { Loading, PagesView } from "../../ui/Async";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { ConfirmDialog } from "../../ui/ConfirmDialog";
import { Data } from "../../ui/Data";
import { Notice } from "../../ui/Notice";
import { useNotify } from "../../ui/notifications";
import { SecretDialog } from "../../ui/SecretDialog";
import { Cell, HeaderCell, Row, Table } from "../../ui/Table";
import { Time } from "../../ui/Timestamp";
import { addressPart, keyOf, plain, type Untrusted } from "../../untrusted";
import { Reach } from "../zone/TsigKeysPage";
import { loadAllZones, useKeysSummary } from "./context";
import { PrivateStatusBadge } from "./DnssecKeyDialogs";
import {
  EditTsigScopeDialog,
  ExportTsigDialog,
  RotateTsigDialog,
  TsigKeyFormDialog,
} from "./TsigKeyDialogs";

/** Global inventory of TSIG keys across zones where the caller holds `manage_tsig` (specs/020). */
export function TsigKeysInventoryPage() {
  const { summary, reloadSummary } = useKeysSummary();
  const notify = useNotify();
  const pages = usePages("keys/tsig", (cursor, signal) => api.allTsigKeys("", cursor, signal));
  const zonesResource = useResource("keys/tsig-zones", loadAllZones);
  const [creating, setCreating] = useState(false);
  const [revealed, setRevealed] = useState<{
    title: Untrusted;
    secret: Untrusted;
    kind: "created" | "rotated";
  }>();
  const [editingTarget, setEditingTarget] = useState<TsigKeyInventoryItem>();
  const [rotatingTarget, setRotatingTarget] = useState<TsigKeyInventoryItem>();
  const [exporting, setExporting] = useState<TsigKeyInventoryItem>();
  const [deletingTarget, setDeletingTarget] = useState<TsigKeyInventoryItem>();
  const [fresh, setFresh] = useState<Record<string, { key: TsigKey; at: number }>>({});

  const remember = (updated: TsigKey) => {
    setFresh((prev) => ({ ...prev, [updated.id]: { key: updated, at: moment() } }));
  };

  const resolvedItems = useMemo(
    () =>
      (pages.items ?? []).map((rawItem): TsigKeyInventoryItem => {
        const latest = fresh[rawItem.id];
        return latest !== undefined && latest.at > pages.at
          ? { ...latest.key, zone: rawItem.zone }
          : rawItem;
      }),
    [pages.items, pages.at, fresh],
  );

  const resolveCurrent = (
    target: TsigKeyInventoryItem | undefined,
  ): TsigKeyInventoryItem | undefined => {
    if (target === undefined) return undefined;
    return resolvedItems.find((item) => item.id === target.id) ?? target;
  };

  const editing = resolveCurrent(editingTarget);
  const rotating = resolveCurrent(rotatingTarget);
  const deleting = resolveCurrent(deletingTarget);

  const manageableZones = useMemo(
    () => (zonesResource.data ?? []).filter((z) => zoneCapabilities(z).manage_tsig),
    [zonesResource.data],
  );

  const refreshAll = () => {
    pages.reload();
    reloadSummary();
  };

  if (zonesResource.data === undefined && zonesResource.loading && pages.error === undefined) {
    return <Loading what="TSIG keys" />;
  }

  return (
    <div className="stack">
      <div className="toolbar">
        <p className="toolbar-text">
          TSIG keys across zones you can manage ({summary.tsig.keys}{" "}
          {summary.tsig.keys === 1 ? "key" : "keys"} in {summary.tsig.zones}{" "}
          {summary.tsig.zones === 1 ? "zone" : "zones"}).
        </p>
        {manageableZones.length > 0 && (
          <Button
            look="primary"
            onPress={() => {
              setCreating(true);
            }}
          >
            New TSIG key
          </Button>
        )}
      </div>
      {(summary.tsig.missing_private > 0 || summary.tsig.expiring_soon > 0) && (
        <Notice tone="warning" title="TSIG keys need attention">
          <p>
            {summary.tsig.missing_private > 0 &&
              `${String(summary.tsig.missing_private)} key(s) are missing their secret on this server. `}
            {summary.tsig.expiring_soon > 0 &&
              `${String(summary.tsig.expiring_soon)} key(s) expire within 30 days.`}
          </p>
        </Notice>
      )}
      <PagesView
        what="TSIG keys"
        pages={pages}
        empty={<p>No TSIG keys exist in zones you can manage.</p>}
      >
        {() => (
          <Table
            label="TSIG keys"
            columns={["Zone", "Name", "Algorithm", "Scope", "Private key", "Expires", "Actions"]}
          >
            {resolvedItems.map((item) => (
              <Row key={`${keyOf(item.zone)}-${item.id}`}>
                <HeaderCell className="code">
                  <Link to={`/zones/${addressPart(item.zone)}/tsig-keys`}>
                    <Data value={item.zone} />
                  </Link>
                </HeaderCell>
                <Cell label="Name" className="code">
                  <Data value={item.key_name} />
                </Cell>
                <Cell label="Algorithm" className="code">
                  {item.algorithm}
                </Cell>
                <Cell label="Scope">
                  <Reach acmeOnly={item.acme_only} acmeName={item.acme_name} rules={item.rules} />
                  {item.allow_transfer_eligible && (
                    <div className="row-note">
                      <Badge tone="info">Transfer-eligible</Badge>
                    </div>
                  )}
                </Cell>
                <Cell label="Private key">
                  <PrivateStatusBadge status={item.private_status} />
                </Cell>
                <Cell label="Expires">
                  {item.expires_at === null ? "Never" : <Time value={item.expires_at} />}
                </Cell>
                <Cell className="cell-actions">
                  <Button
                    small
                    aria-label={`Edit scope of ${plain(item.key_name)}`}
                    onPress={() => {
                      setEditingTarget(item);
                    }}
                  >
                    Edit scope
                  </Button>
                  <Button
                    small
                    aria-label={`Rotate ${plain(item.key_name)}`}
                    onPress={() => {
                      setRotatingTarget(item);
                    }}
                  >
                    Rotate
                  </Button>
                  {item.private_status !== "missing" && (
                    <Button
                      small
                      aria-label={`Export ${plain(item.key_name)}`}
                      onPress={() => {
                        setExporting(item);
                      }}
                    >
                      Export
                    </Button>
                  )}
                  <Button
                    small
                    aria-label={`Delete ${plain(item.key_name)}`}
                    onPress={() => {
                      setDeletingTarget(item);
                    }}
                  >
                    Delete
                  </Button>
                </Cell>
              </Row>
            ))}
          </Table>
        )}
      </PagesView>
      {creating && (
        <TsigKeyFormDialog
          zones={manageableZones}
          onCreated={(created: CreatedTsigKey) => {
            setCreating(false);
            setRevealed({
              title: created.tsig_key.key_name,
              secret: created.secret,
              kind: "created",
            });
            refreshAll();
          }}
          onClose={() => {
            setCreating(false);
          }}
        />
      )}
      {revealed !== undefined && (
        <SecretDialog
          title={
            revealed.kind === "rotated" ? (
              <>
                Key <Data value={revealed.title} /> rotated
              </>
            ) : (
              <>
                Key <Data value={revealed.title} /> created
              </>
            )
          }
          what="secret"
          value={revealed.secret}
          onClose={() => {
            setRevealed(undefined);
          }}
        />
      )}
      {editing !== undefined && (
        <EditTsigScopeDialog
          zone={editing.zone}
          tsigKey={editing}
          onUpdated={(updated) => {
            const name = updated.key_name;
            remember(updated);
            setEditingTarget(undefined);
            notify(
              <>
                Scope of <Data value={name} /> updated.
              </>,
            );
            refreshAll();
          }}
          onClose={() => {
            setEditingTarget(undefined);
          }}
          onRead={refreshAll}
        />
      )}
      {rotating !== undefined && (
        <RotateTsigDialog
          zone={rotating.zone}
          tsigKey={rotating}
          onRotated={(rotated: RotatedTsigKey) => {
            remember(rotated.tsig_key);
            setRotatingTarget(undefined);
            setRevealed({
              title: rotated.tsig_key.key_name,
              secret: rotated.secret,
              kind: "rotated",
            });
            refreshAll();
          }}
          onClose={() => {
            setRotatingTarget(undefined);
          }}
          onRead={refreshAll}
        />
      )}
      {exporting !== undefined && (
        <ExportTsigDialog
          zone={exporting.zone}
          tsigKey={exporting}
          onClose={() => {
            setExporting(undefined);
          }}
        />
      )}
      {deleting !== undefined && (
        <ConfirmDialog
          title="Delete TSIG key"
          action="Delete key"
          failure="Could not delete the key"
          onClose={() => {
            setDeletingTarget(undefined);
          }}
          onRead={refreshAll}
          onConfirm={async () => {
            await api.deleteTsigKey(deleting.zone, deleting);
            const name = deleting.key_name;
            setDeletingTarget(undefined);
            notify(
              <>
                Key <Data value={name} /> deleted.
              </>,
            );
            refreshAll();
          }}
        >
          <p>
            Programs that use{" "}
            <code>
              <Data value={deleting.key_name} />
            </code>{" "}
            stop authenticating immediately.
          </p>
        </ConfirmDialog>
      )}
    </div>
  );
}
