import { useMemo, useState } from "react";
import { Link } from "react-router";
import { api, fieldError } from "../../api/client";
import type { GroupZoneLink, Zone } from "../../api/types";
import { unsureOf, useAction } from "../../hooks/useAction";
import { usePages } from "../../hooks/usePages";
import { useResource } from "../../hooks/useResource";
import { useAccount } from "../../session/context";
import { ChangeError, LoadError, PagesView } from "../../ui/Async";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Data } from "../../ui/Data";
import { Dialog } from "../../ui/Dialog";
import { Checkbox, TextField } from "../../ui/fields";
import { Notice } from "../../ui/Notice";
import { useNotify } from "../../ui/notifications";
import { Cell, HeaderCell, Row, Table } from "../../ui/Table";
import { useUnsaved } from "../../ui/unsaved";
import { keyOf, plain, raw, type Untrusted } from "../../untrusted";
import { zonePath } from "../zone/path";
import { useRecordGroup } from "./context";

const validViewName = /^[a-z0-9][a-z0-9_-]{0,62}$/;

function linkKey(link: { zone: GroupZoneLink["zone"]; view: string | null }): string {
  return keyOf(link.zone, link.view ?? "");
}

function linkLabel(link: { zone: GroupZoneLink["zone"]; view: string | null }): string {
  return link.view === null ? plain(link.zone) : `${plain(link.zone)} (${plain(link.view)})`;
}

async function fetchEditablePrimaryZones(signal: AbortSignal): Promise<Zone[]> {
  const found: Zone[] = [];
  let cursor: string | null = null;
  for (let page = 0; page < 50; page++) {
    const res = await api.zones("", cursor, signal);
    for (const z of res.items) {
      if (
        z.kind === "primary" &&
        (z.alias_of === null || z.alias_of === undefined) &&
        (z.role === "editor" || z.role === "administrator")
      ) {
        found.push(z);
      }
    }
    if (res.next_cursor === null) break;
    cursor = res.next_cursor;
  }
  return found;
}

/** Zones and named views attached to a Record Group, with bulk attach and materialize detach. */
export function GroupZonesPage() {
  const { group, reload: reloadGroup } = useRecordGroup();
  const { administrator } = useAccount();
  const notify = useNotify();

  const pages = usePages(`group-zones/${group.name}`, (cursor, signal) =>
    api.listGroupZones(group.name, cursor, signal),
  );
  const editableZonesResource = useResource(
    administrator ? "editable-primary-zones/admin" : "editable-primary-zones/user",
    (signal) => (administrator ? Promise.resolve([]) : fetchEditablePrimaryZones(signal)),
  );
  const editableZones = useMemo(
    () => editableZonesResource.data ?? [],
    [editableZonesResource.data],
  );
  const editableZoneKeys = useMemo(
    () => new Set(editableZones.map((z) => keyOf(z.name))),
    [editableZones],
  );
  const canAttach = administrator || editableZones.length > 0;

  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  const [attaching, setAttaching] = useState(false);
  const [detaching, setDetaching] = useState<GroupZoneLink[]>();

  const visibleItems = pages.items ?? [];
  const chosen = visibleItems.filter(
    (item) =>
      selected.has(linkKey(item)) && (administrator || editableZoneKeys.has(keyOf(item.zone))),
  );
  const hiddenCount =
    pages.items !== undefined && !pages.hasMore
      ? Math.max(0, group.zone_count - pages.items.length)
      : 0;

  const afterChange = () => {
    setSelected(new Set());
    pages.reload();
    reloadGroup();
  };

  if (!administrator && editableZonesResource.loading) {
    return (
      <p className="loading" role="status">
        Loading linked zones…
      </p>
    );
  }
  if (!administrator && editableZonesResource.error !== undefined) {
    return (
      <LoadError
        what="your editable zones"
        error={editableZonesResource.error}
        onRetry={editableZonesResource.reload}
      />
    );
  }

  return (
    <>
      <div className="toolbar">
        <p className="toolbar-text">
          Linked primary zones and named views inherit records from this group according to their
          ordered priority list.
        </p>
        {canAttach && (
          <Button
            look="primary"
            onPress={() => {
              setAttaching(true);
            }}
          >
            Attach to zones
          </Button>
        )}
      </div>

      {hiddenCount > 0 && (
        <Notice tone="info" title="Additional linked zones outside your scope">
          <p>
            This group is attached to {group.zone_count} total{" "}
            {group.zone_count === 1 ? "zone or view" : "zones or views"} ({visibleItems.length}{" "}
            visible to your account, {hiddenCount} in zones you cannot see).
          </p>
        </Notice>
      )}

      {canAttach && chosen.length > 0 && (
        <div className="selection" role="group" aria-label="Selected linked zones">
          <span role="status">{chosen.length} selected</span>
          <Button
            small
            look="danger"
            onPress={() => {
              setDetaching(chosen);
            }}
          >
            Detach selected
          </Button>
          <Button
            small
            look="quiet"
            onPress={() => {
              setSelected(new Set());
            }}
          >
            Clear selection
          </Button>
        </div>
      )}

      <PagesView
        what="linked zones"
        pages={pages}
        empty={
          <p>
            {group.zone_count > 0
              ? "None of the zones linked to this record group are visible to your account."
              : "No zones or named views are linked to this record group yet."}
          </p>
        }
      >
        {(links) => (
          <Table
            label="Linked zones"
            columns={[
              ...(canAttach ? [{ label: "Select", hidden: true } as const] : []),
              "Zone",
              "View",
              "Position",
              ...(canAttach ? ["Actions"] : []),
            ]}
          >
            {links.map((link) => {
              const key = linkKey(link);
              const label = linkLabel(link);
              const canDetach = administrator || editableZoneKeys.has(keyOf(link.zone));
              const href =
                link.view === null
                  ? zonePath(link.zone)
                  : `${zonePath(link.zone)}?view=${encodeURIComponent(link.view)}`;
              return (
                <Row key={key}>
                  {canAttach && (
                    <Cell className="cell-check">
                      {canDetach && (
                        <input
                          type="checkbox"
                          aria-label={`Select ${label}`}
                          checked={selected.has(key)}
                          onChange={(e) => {
                            setSelected((prev) => {
                              const next = new Set(prev);
                              if (e.target.checked) next.add(key);
                              else next.delete(key);
                              return next;
                            });
                          }}
                        />
                      )}
                    </Cell>
                  )}
                  <HeaderCell className="code">
                    <Link to={href}>
                      <Data value={link.zone} />
                    </Link>
                  </HeaderCell>
                  <Cell label="View">
                    {link.view === null ? (
                      <span className="muted">Default</span>
                    ) : (
                      <Badge tone="neutral">
                        <Data value={link.view} />
                      </Badge>
                    )}
                  </Cell>
                  <Cell label="Position" className="code cell-short">
                    {link.position}
                  </Cell>
                  {canAttach && (
                    <Cell className="cell-actions">
                      {canDetach && (
                        <Button
                          small
                          aria-label={`Detach ${label}`}
                          onPress={() => {
                            setDetaching([link]);
                          }}
                        >
                          Detach
                        </Button>
                      )}
                    </Cell>
                  )}
                </Row>
              );
            })}
          </Table>
        )}
      </PagesView>

      {attaching && (
        <AttachZonesDialog
          groupName={group.name}
          administrator={administrator}
          alreadyLinked={
            new Set(visibleItems.filter((l) => l.view === null).map((l) => keyOf(l.zone)))
          }
          onReload={afterChange}
          onClose={() => {
            setAttaching(false);
          }}
          onAttached={(count) => {
            setAttaching(false);
            notify(
              count === 1
                ? "Attached record group to 1 target."
                : `Attached record group to ${String(count)} targets.`,
            );
            afterChange();
          }}
        />
      )}

      {detaching && (
        <DetachZonesDialog
          groupName={group.name}
          targets={detaching}
          onReload={afterChange}
          onClose={() => {
            setDetaching(undefined);
          }}
          onDetached={(count, materialized) => {
            setDetaching(undefined);
            notify(
              materialized
                ? count === 1
                  ? "Detached and materialized records into 1 target."
                  : `Detached and materialized records into ${String(count)} targets.`
                : count === 1
                  ? "Detached record group from 1 target."
                  : `Detached record group from ${String(count)} targets.`,
            );
            afterChange();
          }}
        />
      )}
    </>
  );
}

interface AttachZonesDialogProps {
  groupName: string;
  administrator: boolean;
  alreadyLinked: ReadonlySet<string>;
  onAttached: (count: number) => void;
  onReload: () => void;
  onClose: () => void;
}

function AttachZonesDialog({
  groupName,
  administrator,
  alreadyLinked,
  onAttached,
  onReload,
  onClose,
}: AttachZonesDialogProps) {
  const [filter, setFilter] = useState("");
  const searchTerm = filter.trim();
  const zonePages = usePages(`attach-zones/${searchTerm}`, (cursor, signal) =>
    api.zones(searchTerm, cursor, signal),
  );
  const [chosenZones, setChosenZones] = useState<ReadonlyMap<string, Untrusted>>(new Map());
  const [view, setView] = useState("");
  const [positionText, setPositionText] = useState("");
  const [localErrors, setLocalErrors] = useState<Record<string, string>>({});

  const dirty = chosenZones.size > 0 || view !== "" || positionText !== "";
  const { guard, forget } = useUnsaved(dirty ? "Zone attachment selection" : undefined);

  const matchingZones = useMemo(
    () =>
      (zonePages.items ?? []).filter(
        (z) =>
          z.kind === "primary" &&
          (z.alias_of === null || z.alias_of === undefined) &&
          (administrator || z.role === "editor" || z.role === "administrator"),
      ),
    [zonePages.items, administrator],
  );

  const attach = useAction(async () => {
    const trimmedView = view.trim();
    const trimmedPos = positionText.trim();
    const selectedZones = [...chosenZones.values()];
    const result = await unsureOf(
      api.attachRecordGroup(groupName, {
        targets: selectedZones.map((zoneName) => ({
          zone: raw(zoneName),
          ...(trimmedView === "" ? {} : { view: trimmedView }),
        })),
        ...(trimmedPos === "" ? {} : { position: Number(trimmedPos) }),
      }),
      onReload,
    );
    forget();
    onAttached(result.targets.length);
  });

  const close = () => {
    guard(() => {
      if (attach.error !== undefined) onReload();
      onClose();
    });
  };

  const validate = (): Record<string, string> => {
    const found: Record<string, string> = {};
    if (chosenZones.size === 0) {
      found.targets = "Select at least one zone to attach.";
    }
    const trimmedView = view.trim();
    if (trimmedView !== "" && (trimmedView === "default" || !validViewName.test(trimmedView))) {
      found.view =
        "Must be a valid named view identifier (lowercase letters, digits, hyphens and underscores; not default).";
    }
    const trimmedPos = positionText.trim();
    if (trimmedPos !== "") {
      const n = Number(trimmedPos);
      if (!/^\d+$/.test(trimmedPos) || !Number.isInteger(n) || n < 0 || n > 31) {
        found.position = "Position must be a whole number from 0 to 31.";
      }
    }
    return found;
  };

  const clearLocal = (field: string) => {
    setLocalErrors((prev) =>
      field in prev ? Object.fromEntries(Object.entries(prev).filter(([k]) => k !== field)) : prev,
    );
  };

  const apiPosErr = fieldError(attach.error, "position");
  const known = apiPosErr !== undefined;

  return (
    <Dialog title="Attach record group to zones" onClose={close} wide>
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          const found = validate();
          setLocalErrors(found);
          if (Object.keys(found).length > 0) return;
          attach.run();
        }}
      >
        <TextField
          code
          autoFocus
          label="Filter zones"
          placeholder="Part of the zone name"
          hint="Searches zones on the server. Selected zones stay checked across searches."
          value={filter}
          onChange={setFilter}
        />
        <fieldset className="record">
          <legend>Target primary zones ({chosenZones.size} selected)</legend>
          {zonePages.loading ? (
            <p className="loading" role="status">
              Loading editable primary zones…
            </p>
          ) : zonePages.error !== undefined && zonePages.items === undefined ? (
            <LoadError
              what="editable primary zones"
              error={zonePages.error}
              onRetry={zonePages.reload}
            />
          ) : matchingZones.length === 0 ? (
            <p className="muted">No editable primary zones match this filter.</p>
          ) : (
            <div className="zone-checklist">
              {matchingZones.map((z) => {
                const k = keyOf(z.name);
                const linkedDefault = alreadyLinked.has(k);
                return (
                  <Checkbox
                    key={k}
                    label={
                      <>
                        <code>
                          <Data value={z.name} />
                        </code>
                        {linkedDefault && view.trim() === "" && (
                          <>
                            {" "}
                            <Badge tone="neutral">Already linked</Badge>
                          </>
                        )}
                      </>
                    }
                    checked={chosenZones.has(k)}
                    onChange={(checked) => {
                      setChosenZones((prev) => {
                        const next = new Map(prev);
                        if (checked) next.set(k, z.name);
                        else next.delete(k);
                        return next;
                      });
                      clearLocal("targets");
                    }}
                  />
                );
              })}
            </div>
          )}
          {zonePages.hasMore && (
            <div className="row">
              <p className="field-hint">
                More matching zones exist on the server. Narrow the search filter or load more.
              </p>
              <Button small isPending={zonePages.loadingMore} onPress={zonePages.loadMore}>
                Load more zones
              </Button>
            </div>
          )}
          {zonePages.error !== undefined && zonePages.items !== undefined && (
            <LoadError what="more zones" error={zonePages.error} onRetry={zonePages.loadMore} />
          )}
          {localErrors.targets !== undefined && (
            <p className="field-error">{localErrors.targets}</p>
          )}
        </fieldset>
        <div className="form-grid">
          <TextField
            code
            label="Named view (optional)"
            placeholder="Leave empty for default view"
            hint="If specified, attaches this group to the named view on each selected zone."
            value={view}
            error={localErrors.view}
            onChange={(value) => {
              setView(value);
              clearLocal("view");
            }}
          />
          <TextField
            code
            label="Position (optional, 0–31)"
            inputMode="numeric"
            placeholder="Append to end"
            hint="0 has highest priority among groups. Leave empty to append."
            value={positionText}
            error={localErrors.position ?? apiPosErr}
            onChange={(value) => {
              setPositionText(value);
              clearLocal("position");
            }}
          />
        </div>
        <ChangeError
          title="Could not attach record group"
          change={attach}
          known={known}
          advice="Close this to see whether the zones are already linked, or try again."
        />
        <div className="dialog-actions">
          <Button onPress={close}>Cancel</Button>
          <Button type="submit" look="primary" isPending={attach.pending}>
            {chosenZones.size <= 1
              ? "Attach to zone"
              : `Attach to ${String(chosenZones.size)} zones`}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

interface DetachZonesDialogProps {
  groupName: string;
  targets: readonly GroupZoneLink[];
  onDetached: (count: number, materialized: boolean) => void;
  onReload: () => void;
  onClose: () => void;
}

function DetachZonesDialog({
  groupName,
  targets,
  onDetached,
  onReload,
  onClose,
}: DetachZonesDialogProps) {
  const [materialize, setMaterialize] = useState(false);

  const detach = useAction(async () => {
    const result = await unsureOf(
      api.detachRecordGroup(groupName, {
        targets: targets.map((t) => ({
          zone: raw(t.zone),
          ...(t.view === null ? {} : { view: t.view }),
        })),
        materialize,
      }),
      onReload,
    );
    onDetached(result.targets.length, Boolean(result.materialized));
  });

  const close = () => {
    onClose();
    if (detach.error !== undefined) onReload();
  };

  return (
    <Dialog title="Detach record group" onClose={close}>
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          detach.run();
        }}
      >
        <p>
          Detach{" "}
          <code>
            <Data value={groupName} />
          </code>{" "}
          from:
        </p>
        <ul className="code-list">
          {targets.map((t) => (
            <li key={linkKey(t)}>
              <Data value={t.zone} />
              {t.view !== null && (
                <>
                  {" "}
                  (view <Data value={t.view} />)
                </>
              )}
            </li>
          ))}
        </ul>
        <Checkbox
          label="Materialize records into target zones"
          hint="Copy the effective records currently supplied by this group into direct record sets on each target in the same atomic batch, avoiding any DNS interruption."
          checked={materialize}
          onChange={setMaterialize}
        />
        <ChangeError
          title="Could not detach record group"
          change={detach}
          advice="Close this to see the current list of linked zones, or try again."
        />
        <div className="dialog-actions">
          <Button onPress={close}>Cancel</Button>
          <Button
            type="submit"
            look={materialize ? "primary" : "danger"}
            isPending={detach.pending}
          >
            {materialize ? "Detach and materialize" : "Detach"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
