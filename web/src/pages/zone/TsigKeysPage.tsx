import { Fragment, useMemo, useState } from "react";
import { api } from "../../api/client";
import type { CreatedTsigKey, RotatedTsigKey, TsigKey, UpdateRule } from "../../api/types";
import { moment } from "../../hooks/moment";
import { usePages } from "../../hooks/usePages";
import { PagesView } from "../../ui/Async";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { ConfirmDialog } from "../../ui/ConfirmDialog";
import { Data } from "../../ui/Data";
import { Checkbox, TextField } from "../../ui/fields";
import { useNotify } from "../../ui/notifications";
import { SecretDialog } from "../../ui/SecretDialog";
import { Cell, HeaderCell, Row, Table } from "../../ui/Table";
import { Time } from "../../ui/Timestamp";
import { keyOf, plain, type Untrusted } from "../../untrusted";
import { PrivateStatusBadge } from "../keys/DnssecKeyDialogs";
import {
  EditTsigScopeDialog,
  ExportTsigDialog,
  RotateTsigDialog,
  TsigKeyFormDialog,
} from "../keys/TsigKeyDialogs";
import { useZone } from "./context";

/** Keys that sign DNS UPDATE messages and zone transfers for this zone (specs/013, specs/020). */
export function TsigKeysPage() {
  const { zone, canManageTsig } = useZone();
  const notify = useNotify();
  const pages = usePages(`tsig/${keyOf(zone.name)}`, (cursor, signal) =>
    api.tsigKeys(zone.name, cursor, signal),
  );
  const [creating, setCreating] = useState(false);
  const [revealed, setRevealed] = useState<{
    keyName: Untrusted;
    secret: Untrusted;
    kind: "created" | "rotated";
  }>();
  const [editingTarget, setEditingTarget] = useState<TsigKey>();
  const [rotatingTarget, setRotatingTarget] = useState<TsigKey>();
  const [exporting, setExporting] = useState<TsigKey>();
  const [deletingTarget, setDeletingTarget] = useState<TsigKey>();
  const [fresh, setFresh] = useState<Record<string, { key: TsigKey; at: number }>>({});

  const remember = (updated: TsigKey) => {
    setFresh((prev) => ({ ...prev, [updated.id]: { key: updated, at: moment() } }));
  };

  const resolvedKeys = useMemo(
    () =>
      (pages.items ?? []).map((rawKey) => {
        const latest = fresh[rawKey.id];
        return latest !== undefined && latest.at > pages.at ? latest.key : rawKey;
      }),
    [pages.items, pages.at, fresh],
  );

  const resolveCurrent = (target: TsigKey | undefined): TsigKey | undefined => {
    if (target === undefined) return undefined;
    return resolvedKeys.find((k) => k.id === target.id) ?? target;
  };

  const editing = resolveCurrent(editingTarget);
  const rotating = resolveCurrent(rotatingTarget);
  const deleting = resolveCurrent(deletingTarget);

  return (
    <>
      <div className="toolbar">
        <p className="toolbar-text">
          Keys for programs that change this zone by DNS UPDATE (RFC 2136) or authenticate zone
          transfers.
        </p>
        {canManageTsig && pages.items !== undefined && (
          <Button
            look="primary"
            onPress={() => {
              setCreating(true);
            }}
          >
            New key
          </Button>
        )}
      </div>
      <PagesView what="keys" pages={pages} empty={<p>This zone has no TSIG keys.</p>}>
        {() => (
          <Table
            label="TSIG keys"
            columns={[
              "Name",
              "Algorithm",
              "Can change",
              "Private key",
              "Created by",
              "Expires",
              "Actions",
            ]}
          >
            {resolvedKeys.map((key) => (
              <Row key={key.id}>
                <HeaderCell className="code">
                  <Data value={key.key_name} />
                </HeaderCell>
                <Cell label="Algorithm" className="code">
                  {key.algorithm}
                </Cell>
                <Cell label="Can change">
                  <Reach acmeOnly={key.acme_only} acmeName={key.acme_name} rules={key.rules} />
                  {key.allow_transfer_eligible && (
                    <div className="row-note">
                      <Badge tone="info">Transfer-eligible</Badge>
                    </div>
                  )}
                </Cell>
                <Cell label="Private key">
                  <PrivateStatusBadge status={key.private_status} />
                </Cell>
                <Cell label="Created by">
                  <Data value={key.owner} />
                </Cell>
                <Cell label="Expires">
                  {key.expires_at === null ? "Never" : <Time value={key.expires_at} />}
                </Cell>
                <Cell className="cell-actions">
                  {canManageTsig && (
                    <>
                      <Button
                        small
                        aria-label={`Edit scope of ${plain(key.name)}`}
                        onPress={() => {
                          setEditingTarget(key);
                        }}
                      >
                        Edit scope
                      </Button>
                      <Button
                        small
                        aria-label={`Rotate ${plain(key.name)}`}
                        onPress={() => {
                          setRotatingTarget(key);
                        }}
                      >
                        Rotate
                      </Button>
                      {key.private_status !== "missing" && (
                        <Button
                          small
                          aria-label={`Export ${plain(key.name)}`}
                          onPress={() => {
                            setExporting(key);
                          }}
                        >
                          Export
                        </Button>
                      )}
                      <Button
                        small
                        aria-label={`Delete ${plain(key.name)}`}
                        onPress={() => {
                          setDeletingTarget(key);
                        }}
                      >
                        Delete
                      </Button>
                    </>
                  )}
                </Cell>
              </Row>
            ))}
          </Table>
        )}
      </PagesView>
      {creating && (
        <TsigKeyFormDialog
          zone={zone.name}
          pages={pages}
          onClose={() => {
            setCreating(false);
          }}
          onCreated={(created: CreatedTsigKey) => {
            setCreating(false);
            setRevealed({
              keyName: created.tsig_key.key_name,
              secret: created.secret,
              kind: "created",
            });
            pages.reload();
          }}
        />
      )}
      {revealed !== undefined && (
        <SecretDialog
          title={
            revealed.kind === "rotated" ? (
              <>
                Key <Data value={revealed.keyName} /> rotated
              </>
            ) : (
              <>
                Key <Data value={revealed.keyName} /> created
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
          zone={zone.name}
          tsigKey={editing}
          onUpdated={(updated) => {
            const name = updated.name;
            remember(updated);
            setEditingTarget(undefined);
            notify(
              <>
                Scope of <Data value={name} /> updated.
              </>,
            );
            pages.reload();
          }}
          onClose={() => {
            setEditingTarget(undefined);
          }}
          onRead={pages.reload}
        />
      )}
      {rotating !== undefined && (
        <RotateTsigDialog
          zone={zone.name}
          tsigKey={rotating}
          onRotated={(rotated: RotatedTsigKey) => {
            remember(rotated.tsig_key);
            setRotatingTarget(undefined);
            setRevealed({
              keyName: rotated.tsig_key.key_name,
              secret: rotated.secret,
              kind: "rotated",
            });
            pages.reload();
          }}
          onClose={() => {
            setRotatingTarget(undefined);
          }}
          onRead={pages.reload}
        />
      )}
      {exporting !== undefined && (
        <ExportTsigDialog
          zone={zone.name}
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
          onRead={pages.reload}
          onConfirm={async () => {
            await api.deleteTsigKey(zone.name, deleting);
            setDeletingTarget(undefined);
            notify(
              <>
                Key <Data value={deleting.name} /> deleted.
              </>,
            );
            pages.reload();
          }}
        >
          <p>
            Programs that use{" "}
            <code>
              <Data value={deleting.name} />
            </code>{" "}
            stop changing this zone at once.
          </p>
        </ConfirmDialog>
      )}
    </>
  );
}

/** What a key or token may change (or read, when a viewer token has granular rules). */
export function Reach({
  acmeOnly,
  acmeName,
  rules,
  readOnly = false,
}: {
  acmeOnly: boolean;
  acmeName: Untrusted | null;
  rules?: UpdateRule[] | null | undefined;
  readOnly?: boolean;
}) {
  if (rules && rules.length > 0) {
    return (
      <>
        {readOnly ? "Nothing, only reads rules: " : "Rules: "}
        {rules.map((r, i) => (
          <Fragment key={i}>
            {i > 0 && "; "}
            <code>
              <Data value={r.pattern} />
            </code>
            {r.types.length > 0 && ` (${r.types.join(", ")})`}
          </Fragment>
        ))}
      </>
    );
  }
  if (readOnly) return <>Nothing, only reads</>;
  if (!acmeOnly) return <>Every record</>;
  return (
    <>
      Only ACME challenges
      {acmeName !== null && (
        <>
          {" "}
          at or below{" "}
          <code>
            <Data value={acmeName} />
          </code>
        </>
      )}
    </>
  );
}

interface AcmeFieldsProps {
  acmeOnly: boolean;
  acmeName: string;
  onAcmeOnly: (value: boolean) => void;
  onAcmeName: (value: string) => void;
  error: Untrusted | undefined;
}

/** The ACME restriction, the same for keys and tokens (specs/013). */
export function AcmeFields(props: AcmeFieldsProps) {
  const { acmeOnly, acmeName, onAcmeOnly, onAcmeName, error } = props;
  return (
    <>
      <Checkbox
        label="Only ACME challenges"
        hint="It changes only TXT records in _acme-challenge."
        checked={acmeOnly}
        onChange={onAcmeOnly}
      />
      {acmeOnly && (
        <TextField
          code
          label="At or below the name"
          placeholder="www.example.net"
          hint="Optional, and complete. Empty means any name of the zone."
          value={acmeName}
          onChange={onAcmeName}
          error={error}
        />
      )}
    </>
  );
}
