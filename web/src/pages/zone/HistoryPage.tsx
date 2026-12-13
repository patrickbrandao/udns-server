import { Fragment, useState } from "react";
import { useSearchParams } from "react-router";
import { api } from "../../api/client";
import type { Batch, Origin, RestoreTarget } from "../../api/types";
import { useDebounced } from "../../hooks/useDebounced";
import { usePages } from "../../hooks/usePages";
import { PagesView } from "../../ui/Async";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Data } from "../../ui/Data";
import { Diff } from "../../ui/Diff";
import { TextField } from "../../ui/fields";
import { useNotify } from "../../ui/notifications";
import { fullTime } from "../../ui/time";
import { Time } from "../../ui/Timestamp";
import { keyOf, plain, raw } from "../../untrusted";
import { useZone } from "./context";
import { RestoreDialog } from "./RestoreDialog";

const origins: Record<Origin, string> = {
  web: "web interface",
  api: "API",
  mcp: "MCP",
  dns_update: "DNS UPDATE",
  cli: "command line",
};

/** Timeline of a zone: who changed what, comparison with the zone of today and restoration. */
export function HistoryPage() {
  const { zone, reload } = useZone();
  const notify = useNotify();
  const [params, setParams] = useSearchParams();
  const name = params.get("name") ?? "";
  const settled = useDebounced(name.trim());
  const pages = usePages(`history/${keyOf(zone.name)}/${settled}`, (cursor, signal) =>
    api.history(zone.name, settled, cursor, signal),
  );
  const [target, setTarget] = useState<{ target: RestoreTarget; batch: Batch }>();

  return (
    <>
      <div className="toolbar" role="search" aria-label="Filter history">
        <TextField
          code
          type="search"
          label="Changes to the name"
          placeholder="Part of the name"
          value={name}
          onChange={(value) => {
            setParams(value === "" ? {} : { name: value }, { replace: true });
          }}
        />
      </div>
      <PagesView
        what="the history"
        pages={pages}
        empty={
          <p>
            {settled === ""
              ? "No change is kept for this zone. The history goes back 90 days, unless the server was set to another time."
              : "No change to a name like this is kept."}
          </p>
        }
      >
        {(batches) => (
          <ol className="timeline">
            {batches.map((batch, i) => (
              <BatchItem
                key={batch.id}
                batch={batch}
                newest={i === 0 && settled === ""}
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
  onRestore: (target: RestoreTarget) => void;
}

function BatchItem({ batch, newest, onRestore }: BatchItemProps) {
  const { canEdit } = useZone();
  const [open, setOpen] = useState(false);
  const count = batch.changes.length;
  const when = fullTime(new Date(batch.time));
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
          <strong>
            <Data value={batch.author} />
          </strong>{" "}
          <span className="muted">
            via {origins[batch.origin]}, on <Data value={batch.server} />
          </span>
        </p>
        <p className="code">
          {batch.changes.slice(0, 3).map((c, i) => (
            <Fragment key={i}>
              {i > 0 && ", "}
              <Data value={c.name} /> {c.type}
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
        {!newest && (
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
        {canEdit && lost < count && (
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
          batch.changes.map((change) => (
            <li key={keyOf(change.name, change.type)} className="review-item">
              <div className="review-head">
                <h3 className="code">
                  <Data value={change.name} /> {change.type}
                </h3>
                {!change.applied && <Badge tone="warning">Not applied</Badge>}
              </div>
              {!change.applied && (
                <p>A newer version of this set, from another server, had already won.</p>
              )}
              <Diff before={change.before} after={change.after} />
              {canEdit && change.applied && (
                <Button
                  small
                  aria-label={`Restore the previous value of ${plain(change.name)} ${change.type}, before ${when}`}
                  onPress={() => {
                    onRestore({
                      scope: "rrset",
                      batch: batch.id,
                      name: raw(change.name),
                      type: change.type,
                    });
                  }}
                >
                  Restore the previous value
                </Button>
              )}
            </li>
          ))}
      </ul>
    </li>
  );
}
