import { useState, type ReactNode } from "react";
import { Link } from "react-router";
import { api } from "../api/client";
import { useAction } from "../hooks/useAction";
import { usePages } from "../hooks/usePages";
import { useStatus } from "../layout/status";
import { ChangeError, Loading, PagesView } from "../ui/Async";
import { Button } from "../ui/Button";
import { Data } from "../ui/Data";
import { SelectField } from "../ui/fields";
import { Notice } from "../ui/Notice";
import { useNotify } from "../ui/notifications";
import { Cell, HeaderCell, Row, Table } from "../ui/Table";
import { Time } from "../ui/Timestamp";
import { keyOf } from "../untrusted";
import { zonePath } from "./zone/path";

/** Query logging of this server and by zone, and the debug mode (specs/014). */
export function LoggingPage() {
  const { status, failure, refresh } = useStatus();
  const zones = usePages("zones-logging", (cursor, signal) => api.zonesLogging(cursor, signal));
  return (
    <div className="stack-wide">
      {status === undefined &&
        (failure !== undefined ? (
          <Notice tone="danger" alert title="Could not load the state of the logs">
            <Button small onPress={refresh}>
              Try again
            </Button>
          </Notice>
        ) : (
          <Loading what="the state of the logs" />
        ))}
      {status !== undefined && (
        <>
          <Switch
            id="server-log"
            title={
              <>
                Every query to <Data value={status.server} />
              </>
            }
            description="Writes each query that this server answers, for every zone, in its query log. The log keeps the address of who asks. It applies only to this server."
            name="query logging"
            until={status.query_log_until}
            onRead={refresh}
            onChange={async (hours) => {
              await api.setServerQueryLog(hours);
              refresh();
            }}
          />
          <section aria-labelledby="zone-log">
            <h2 id="zone-log">Zones being logged</h2>
            <p className="muted">
              Turn it on in the settings of each zone. It applies to every server.
            </p>
            <PagesView
              what="the zones being logged"
              pages={zones}
              empty={<p>No zone is being logged.</p>}
            >
              {(items) => (
                <Table label="Zones being logged" columns={["Zone", "Until"]}>
                  {items.map((zone) => (
                    <Row key={keyOf(zone.name)}>
                      <HeaderCell className="code">
                        <Link to={zonePath(zone.name, "settings")}>
                          <Data value={zone.name} />
                        </Link>
                      </HeaderCell>
                      <Cell label="Until">
                        {zone.query_log.until === null ? (
                          "No end set"
                        ) : (
                          <Time value={zone.query_log.until} />
                        )}
                      </Cell>
                    </Row>
                  ))}
                </Table>
              )}
            </PagesView>
          </section>
          <Switch
            id="debug"
            title={
              <>
                Debug mode of <Data value={status.server} />
              </>
            }
            description="Writes every DNS request and answer in full, and the ones of the API without passwords, tokens or secrets. It is a lot of data: use it for a short time."
            name="debug mode"
            until={status.debug_until}
            onRead={refresh}
            onChange={async (hours) => {
              await api.setDebug(hours);
              refresh();
            }}
          />
        </>
      )}
    </div>
  );
}

interface SwitchProps {
  id: string;
  title: ReactNode;
  description: string;
  name: string;
  until: string | null;
  onChange: (hours: number | null) => Promise<void>;
  onRead: () => void;
}

/** Something that stays on for at most 72 hours. */
function Switch({ id, title, description, name, until, onChange, onRead }: SwitchProps) {
  const notify = useNotify();
  const [hours, setHours] = useState("1");
  const on = until !== null;
  const change = useAction(async () => {
    await onChange(on ? null : Number(hours));
    notify(on ? `Turned ${name} off.` : `Turned ${name} on.`);
  });
  return (
    <section aria-labelledby={id} className="form-narrow">
      <h2 id={id}>{title}</h2>
      <p>{description}</p>
      {on ? (
        <p>
          <strong>On</strong> until <Time value={until} />.
        </p>
      ) : (
        <SelectField
          label={`Keep ${name} on for`}
          value={hours}
          options={["1", "4", "24", "72"].map((h) => ({
            value: h,
            label: h === "1" ? "1 hour" : `${h} hours`,
          }))}
          onChange={setHours}
        />
      )}
      <ChangeError
        title={`Could not change ${name}`}
        change={change}
        advice="Read the state of the server before you try again."
        onRead={() => {
          change.settle();
          onRead();
        }}
      />
      <p>
        <Button isPending={change.pending} onPress={change.run}>
          {on ? `Turn ${name} off` : `Turn ${name} on`}
        </Button>
      </p>
    </section>
  );
}
