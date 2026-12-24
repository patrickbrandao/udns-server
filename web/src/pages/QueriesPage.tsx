import { useSearchParams } from "react-router";
import { api, ApiError, errorMessage } from "../api/client";
import { isProblem } from "../api/problem";
import type { QueryEntry } from "../api/types";
import { usePages } from "../hooks/usePages";
import { PagesView } from "../ui/Async";
import { Badge, type Tone } from "../ui/Badge";
import { Button } from "../ui/Button";
import { Data } from "../ui/Data";
import { Notice } from "../ui/Notice";
import { SearchField } from "../ui/SearchField";
import { Cell, HeaderCell, Row, Table } from "../ui/Table";
import { Time } from "../ui/Timestamp";

function formatClient(client: string, port: number): string {
  return client.includes(":") ? `[${client}]:${String(port)}` : `${client}:${String(port)}`;
}

function formatDuration(us: number): string {
  return us >= 1000 ? `${(us / 1000).toFixed(1)} ms` : `${String(us)} µs`;
}

function rcodeTone(rcode: string): Tone {
  if (rcode === "NOERROR") return "ok";
  if (rcode === "NXDOMAIN") return "neutral";
  return "danger";
}

function queryRow(entry: QueryEntry, index: number) {
  return (
    <Row key={`${entry.time}-${String(index)}`}>
      <HeaderCell>
        <Time value={entry.time} />
      </HeaderCell>
      <Cell label="Client">
        <span className="code">{formatClient(entry.client, entry.port)}</span>{" "}
        <span className="muted">{entry.transport.toUpperCase()}</span>
        {entry.ecs !== null && <span className="muted"> ECS {entry.ecs}</span>}
      </Cell>
      <Cell label="Query" className="code">
        <span>
          <Data value={entry.name} /> {entry.type}
        </span>
      </Cell>
      <Cell label="Zone">
        {entry.zone === null ? (
          <span className="muted">None</span>
        ) : (
          <span className="code">
            <Data value={entry.zone} />
          </span>
        )}
        {entry.view !== null && <span className="muted"> ({entry.view})</span>}
      </Cell>
      <Cell label="Answer">
        <Badge tone={rcodeTone(entry.rcode)}>{entry.rcode}</Badge>{" "}
        <span className="muted">{entry.size} B</span>
      </Cell>
      <Cell label="Duration">{formatDuration(entry.duration_us)}</Cell>
    </Row>
  );
}

/** Logged DNS queries read from this server's query log files (specs/014). */
export function QueriesPage() {
  const [params] = useSearchParams();
  const zone = (params.get("zone") ?? "").trim();
  const pages = usePages(`queries/${zone}`, (cursor, signal) =>
    api.queryLogEntries(zone, cursor, signal),
  );
  const unavailable =
    !pages.loading &&
    pages.error instanceof ApiError &&
    isProblem(pages.error.problem, "log_unavailable");

  return (
    <>
      <div className="toolbar" role="search">
        <SearchField param="zone" label="Zone" placeholder="Whole zone name" />
      </div>
      {unavailable ? (
        <Notice tone="info" title="Query log cannot be read here">
          <p>
            <Data sentence value={errorMessage(pages.error)} />
          </p>
          <p>
            Read logged queries at their configured destination (such as syslog or standard output),
            or add <code>file</code> to <code>log.query</code> to view them here.
          </p>
          <Button small onPress={pages.reload}>
            Try again
          </Button>
        </Notice>
      ) : (
        <PagesView
          what="the query log"
          pages={pages}
          empty={
            <p>
              {zone === ""
                ? "No queries were logged yet."
                : "No queries were logged for this zone."}
            </p>
          }
        >
          {(entries) => (
            <Table
              label="Logged queries"
              columns={["Time", "Client", "Query", "Zone", "Answer", "Duration"]}
            >
              {entries.map(queryRow)}
            </Table>
          )}
        </PagesView>
      )}
    </>
  );
}
