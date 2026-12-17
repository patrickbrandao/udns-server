import { useState, type ReactNode } from "react";
import { Link } from "react-router";
import { api, mayBeDone, type ServerSwitchName } from "../api/client";
import type { ServerSwitch } from "../api/types";
import { useAction } from "../hooks/useAction";
import { usePages } from "../hooks/usePages";
import { useResource } from "../hooks/useResource";
import { useStatus } from "../layout/status";
import { ChangeError, PagesView, ResourceView } from "../ui/Async";
import { Button } from "../ui/Button";
import { Data } from "../ui/Data";
import { SelectField } from "../ui/fields";
import { useNotify } from "../ui/notifications";
import { Cell, HeaderCell, Row, Table } from "../ui/Table";
import { Time } from "../ui/Timestamp";
import { keyOf } from "../untrusted";
import { zonePath } from "./zone/path";

/** Query logging of this server and by zone, and the debug mode (specs/014). */
export function LoggingPage() {
  const zones = usePages("zones-logging", (cursor, signal) => api.zonesLogging(cursor, signal));
  return (
    <div className="stack-wide">
      <SwitchSection
        id="server-log"
        path="query-log"
        title={(server) => <>Every query to {server}</>}
        description="Writes each query that this server answers, for every zone, in its query log. The log keeps the address of who asks. It applies only to this server."
        name="query logging"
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
      <SwitchSection
        id="debug"
        path="debug"
        title={(server) => <>Debug mode of {server}</>}
        description="Writes every DNS request and answer in full, and the ones of the API without passwords, tokens or secrets. It is a lot of data: use it for a short time."
        name="debug mode"
      />
    </div>
  );
}

interface SwitchSectionProps {
  id: string;
  path: ServerSwitchName;
  /** With the name of the server, when it is known. */
  title: (server: ReactNode) => ReactNode;
  description: string;
  name: string;
}

/** Something of the server that stays on for at most 72 hours. */
function SwitchSection({ id, path, title, description, name }: SwitchSectionProps) {
  const { status, refresh } = useStatus();
  const resource = useResource(path, (signal) => api.serverSwitch(path, signal));
  return (
    <section aria-labelledby={id} className="form-narrow">
      <h2 id={id}>{title(status ? <Data value={status.server} /> : "this server")}</h2>
      <p>{description}</p>
      <ResourceView what={`the state of ${name}`} resource={resource}>
        {(current) => (
          <SwitchForm
            path={path}
            name={name}
            current={current}
            onRead={() => {
              resource.reload();
              refresh();
            }}
            onDrop={resource.drop}
            onChanged={(next) => {
              resource.replace(next);
              refresh();
            }}
          />
        )}
      </ResourceView>
    </section>
  );
}

interface SwitchFormProps {
  path: ServerSwitchName;
  name: string;
  current: ServerSwitch;
  onRead: () => void;
  onDrop: () => void;
  onChanged: (next: ServerSwitch) => void;
}

function SwitchForm({ path, name, current, onRead, onDrop, onChanged }: SwitchFormProps) {
  const notify = useNotify();
  const [hours, setHours] = useState("1");
  const { enabled: on, until } = current;
  const change = useAction(async () => {
    const next = { enabled: !on, hours: on ? null : Number(hours) };
    try {
      onChanged(await api.setServerSwitch(path, current, next));
    } catch (error) {
      if (mayBeDone(error)) onDrop();
      throw error;
    }
    notify(on ? `Turned ${name} off.` : `Turned ${name} on.`);
  });
  return (
    <>
      {on ? (
        <p>
          <strong>On</strong>
          {until !== null && (
            <>
              {" "}
              until <Time value={until} />
            </>
          )}
          .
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
    </>
  );
}
