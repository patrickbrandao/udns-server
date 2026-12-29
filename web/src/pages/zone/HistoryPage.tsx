import { Fragment, useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { api } from "../../api/client";
import type { Batch, HistoryChange, RestoreTarget } from "../../api/types";
import { usePages } from "../../hooks/usePages";
import { useResource } from "../../hooks/useResource";
import { effectiveViewRole } from "../../layout/access";
import { PagesView } from "../../ui/Async";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Data } from "../../ui/Data";
import { Diff } from "../../ui/Diff";
import { SelectField } from "../../ui/fields";
import { origins } from "../../ui/origins";
import { useNotify } from "../../ui/notifications";
import { SearchField } from "../../ui/SearchField";
import { fullTime } from "../../ui/time";
import { Time } from "../../ui/Timestamp";
import { keyOf, plain, raw } from "../../untrusted";
import { useZone } from "./context";
import { RestoreDialog } from "./RestoreDialog";

/** Timeline of a zone: who changed what, comparison with the zone of today and restoration. */
export function HistoryPage() {
  const { zone, reload, hasDefaultView, firstAllowedView } = useZone();
  const notify = useNotify();
  const [params, setParams] = useSearchParams();
  const name = (params.get("name") ?? "").trim();
  const rawView = (params.get("view") ?? "").trim();
  const view = !hasDefaultView && rawView === "" ? firstAllowedView : rawView;
  useEffect(() => {
    if (!hasDefaultView && rawView === "" && firstAllowedView !== "") {
      setParams(
        (previous) => {
          const next = new URLSearchParams(previous);
          next.set("view", firstAllowedView);
          return next;
        },
        { replace: true },
      );
    }
  }, [hasDefaultView, rawView, firstAllowedView, setParams]);

  const viewsResource = useResource(`views/${keyOf(zone.name)}`, (signal) =>
    api.listViews(zone.name, signal),
  );
  const namedViews = viewsResource.data
    ? [...viewsResource.data.items].sort(
        (a, b) => a.priority - b.priority || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0),
      )
    : [];
  const activeViewInfo = view !== "" ? namedViews.find((v) => v.name === view) : undefined;
  const activeRole = effectiveViewRole(zone, view, activeViewInfo?.role);
  const noAccessibleViews = !hasDefaultView && view === "";
  const canEditView =
    !noAccessibleViews &&
    zone.kind === "primary" &&
    (activeRole === "editor" || activeRole === "zone_admin");

  const pages = usePages(
    noAccessibleViews
      ? `history/${keyOf(zone.name)}/no-accessible-views`
      : `history/${keyOf(zone.name)}/${keyOf(view)}/${name}`,
    (cursor, signal) =>
      noAccessibleViews
        ? Promise.resolve({ items: [], next_cursor: null })
        : api.history(zone.name, name, cursor, signal, view === "" ? undefined : view),
  );
  const [target, setTarget] = useState<{ target: RestoreTarget; batch: Batch }>();

  return (
    <>
      <div className="toolbar" role="search" aria-label="Filter history">
        <div className="toolbar-filters">
          {(namedViews.length > 0 || view !== "") && (
            <SelectField
              label="View"
              value={view}
              options={[
                ...(hasDefaultView ? [{ value: "", label: "Default" }] : []),
                ...namedViews.map((v) => ({
                  value: v.name,
                  label: `${v.name} (priority ${String(v.priority)})`,
                })),
              ]}
              onChange={(next) => {
                setParams(
                  (previous) => {
                    const updated = new URLSearchParams(previous);
                    if (next === "") updated.delete("view");
                    else updated.set("view", next);
                    return updated;
                  },
                  { replace: true },
                );
              }}
            />
          )}
          <SearchField
            code
            param="name"
            label="Changes to the name"
            placeholder="Whole name, as www"
          />
        </div>
      </div>
      <PagesView
        what="the history"
        pages={pages}
        empty={
          <p>
            {noAccessibleViews
              ? "No accessible views are configured for your account in this zone."
              : name === ""
                ? "No change is kept for this zone. The history goes back 90 days, unless the server was set to another time."
                : "No change to this name is kept."}
          </p>
        }
      >
        {(batches) => (
          <ol className="timeline">
            {batches.map((batch, i) => (
              <BatchItem
                key={batch.id}
                batch={batch}
                newest={i === 0 && name === ""}
                canEdit={canEditView}
                onRestore={(next) => {
                  setTarget({ target: next, batch });
                }}
              />
            ))}
          </ol>
        )}
      </PagesView>
      {target && (
        <RestoreDialog
          {...target}
          view={view === "" ? undefined : view}
          canEdit={canEditView}
          onClose={() => {
            setTarget(undefined);
          }}
          onRestored={() => {
            setTarget(undefined);
            notify("Restored as a new change.");
            pages.reload();
            reload();
          }}
        />
      )}
    </>
  );
}

interface BatchItemProps {
  batch: Batch;
  newest: boolean;
  canEdit: boolean;
  onRestore: (target: RestoreTarget) => void;
}

function BatchItem({ batch, newest, canEdit, onRestore }: BatchItemProps) {
  const [open, setOpen] = useState(false);
  const count = batch.changes.length;
  const when = fullTime(new Date(batch.time));
  // Only the records come back: the history says of the rest just that it changed.
  const records = batch.changes.some((c) => c.item === "rrset" && c.applied);
  const lost = batch.changes.filter((c) => !c.applied).length;
  const label = `${open ? "Hide" : "Show"} ${count === 1 ? "1 change" : `${String(count)} changes`}`;
  const listId = `changes-${batch.id}`;
  return (
    <li className="timeline-item">
      <div className="timeline-head">
        <h2>
          <Time value={batch.time} />
        </h2>
        <p>
          {raw(batch.author) === raw("") ? (
            batch.origin === "server" ? (
              <>
                <strong>The server</strong>{" "}
                <span className="muted">
                  on <Data value={batch.server} />
                </span>
              </>
            ) : (
              <span className="muted">
                via {origins[batch.origin]}, on <Data value={batch.server} />
              </span>
            )
          ) : (
            <>
              <strong>
                <Data value={batch.author} />
              </strong>{" "}
              <span className="muted">
                via {origins[batch.origin]}, on <Data value={batch.server} />
              </span>
            </>
          )}
        </p>
        <p className="code">
          {batch.changes.slice(0, 3).map((c, i) => (
            <Fragment key={i}>
              {i > 0 && ", "}
              <ChangeName change={c} />
            </Fragment>
          ))}
          {count > 3 && <span className="muted"> and {count - 3} more</span>}
        </p>
        {lost > 0 && (
          <Badge tone="warning">{lost === count ? "Not applied" : "Partly applied"}</Badge>
        )}
      </div>
      <div className="row">
        <Button
          small
          aria-expanded={open}
          aria-controls={listId}
          aria-label={`${label} of ${when}`}
          onPress={() => {
            setOpen(!open);
          }}
        >
          {label}
        </Button>
        {canEdit && !newest && (
          <Button
            small
            aria-label={`Compare with now the zone after ${when}`}
            onPress={() => {
              onRestore({ scope: "instant", batch: batch.id });
            }}
          >
            Compare with now
          </Button>
        )}
        {canEdit && records && (
          <Button
            small
            aria-label={`Undo this batch of ${when}`}
            onPress={() => {
              onRestore({ scope: "batch", batch: batch.id });
            }}
          >
            Undo this batch
          </Button>
        )}
      </div>
      <ul id={listId} className="review" hidden={!open}>
        {open &&
          batch.changes.map((change, i) => (
            <li key={i} className="review-item">
              <div className="review-head">
                <h3 className="code">
                  <ChangeName change={change} />
                </h3>
                {!change.applied && <Badge tone="warning">Not applied</Badge>}
              </div>
              {!change.applied && <p>A newer version, from another server, had already won.</p>}
              {change.item === "rrset" && <Diff before={change.before} after={change.after} />}
              {canEdit && (
                <RestoreButton change={change} batch={batch} when={when} onRestore={onRestore} />
              )}
            </li>
          ))}
      </ul>
    </li>
  );
}

/** What changed, in a few words. Only a set of records has a name. */
export function ChangeName({ change: { item, action, name, type } }: { change: HistoryChange }) {
  if (name !== null) {
    return (
      <>
        <Data value={name} /> {type}
      </>
    );
  }
  return <>{item === "dnssec" ? `DNSSEC ${action}` : `Zone ${action}`}</>;
}

interface RestoreButtonProps {
  change: HistoryChange;
  batch: Batch;
  when: string;
  onRestore: (target: RestoreTarget) => void;
}

/** Brings back what a set had before the change or, of one that lost to another, what it wrote. */
function RestoreButton({ change, batch, when, onRestore }: RestoreButtonProps) {
  const { name, type, applied } = change;
  if (name === null || type === null) return null;
  const value = applied ? "before" : "after";
  return (
    <Button
      small
      aria-label={
        applied
          ? `Restore the previous value of ${plain(name)} ${type}, before ${when}`
          : `Restore the value of ${plain(name)} ${type} that was not applied on ${when}`
      }
      onPress={() => {
        onRestore({ scope: "rrset", batch: batch.id, name: raw(name), type, value });
      }}
    >
      {applied ? "Restore the previous value" : "Restore this value"}
    </Button>
  );
}
