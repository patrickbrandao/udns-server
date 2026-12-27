import { useState } from "react";
import { useSearchParams } from "react-router";
import { api, ApiError, errorMessage, type QueryExportFilter } from "../api/client";
import { isProblem } from "../api/problem";
import { isInstant } from "../api/shapes";
import type { QueryEntry } from "../api/types";
import { useAction } from "../hooks/useAction";
import { usePages } from "../hooks/usePages";
import { ActionError, PagesView } from "../ui/Async";
import { Badge, type Tone } from "../ui/Badge";
import { Button } from "../ui/Button";
import { Data } from "../ui/Data";
import { SelectField, TextField } from "../ui/fields";
import { Notice } from "../ui/Notice";
import { useNotify } from "../ui/notifications";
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

function downloadText(content: string, filename: string, mimeType: string): void {
  if (typeof URL.createObjectURL !== "function") return;
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.rel = "noopener";
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => {
    URL.revokeObjectURL(url);
  }, 1000);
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

const tokenPattern = /^[A-Za-z0-9-]{1,32}$/;

/** Logged DNS queries read from this server's query log files (specs/014, F9). */
export function QueriesPage() {
  const [params] = useSearchParams();
  const notify = useNotify();
  const zone = (params.get("zone") ?? "").trim();
  const pages = usePages(`queries/${zone}`, (cursor, signal) =>
    api.queryLogEntries(zone, cursor, signal),
  );
  const unavailable =
    !pages.loading &&
    pages.error instanceof ApiError &&
    isProblem(pages.error.problem, "log_unavailable");

  const [format, setFormat] = useState<"ndjson" | "csv">("ndjson");
  const [exportName, setExportName] = useState("");
  const [exportType, setExportType] = useState("");
  const [exportRcode, setExportRcode] = useState("");
  const [exportTransport, setExportTransport] = useState<
    "" | NonNullable<QueryExportFilter["transport"]>
  >("");
  const [since, setSince] = useState("");
  const [until, setUntil] = useState("");
  const [limit, setLimit] = useState("1000");
  const [exportErrors, setExportErrors] = useState<Record<string, string>>({});

  const exportAction = useAction(async () => {
    const filter: QueryExportFilter = {
      format,
      zone: zone === "" ? undefined : zone,
      name: exportName.trim() === "" ? undefined : exportName.trim(),
      type: exportType.trim() === "" ? undefined : exportType.trim().toUpperCase(),
      rcode: exportRcode.trim() === "" ? undefined : exportRcode.trim().toUpperCase(),
      transport: exportTransport === "" ? undefined : exportTransport,
      since: since.trim() === "" ? undefined : since.trim(),
      until: until.trim() === "" ? undefined : until.trim(),
      limit: limit.trim() === "" ? undefined : Number(limit.trim()),
    };
    const data = await api.exportQueries(filter);
    const filename = format === "csv" ? "query-log.csv" : "query-log.ndjson";
    const mime = format === "csv" ? "text/csv;charset=utf-8" : "application/x-ndjson;charset=utf-8";
    downloadText(data, filename, mime);
    notify(format === "csv" ? "Query log exported as CSV." : "Query log exported as NDJSON.");
  });

  const validateExport = (): Record<string, string> => {
    const found: Record<string, string> = {};
    const trimmedType = exportType.trim();
    if (trimmedType !== "" && !tokenPattern.test(trimmedType)) {
      found.type = "Enter a valid DNS record type (letters, digits, or hyphens).";
    }
    const trimmedRcode = exportRcode.trim();
    if (trimmedRcode !== "" && !tokenPattern.test(trimmedRcode)) {
      found.rcode = "Enter a valid response code (letters, digits, or hyphens).";
    }
    const trimmedSince = since.trim();
    if (trimmedSince !== "" && !isInstant(trimmedSince)) {
      found.since = "Enter an RFC 3339 timestamp with time zone, e.g. 2026-01-31T00:00:00Z.";
    }
    const trimmedUntil = until.trim();
    if (trimmedUntil !== "" && !isInstant(trimmedUntil)) {
      found.until = "Enter an RFC 3339 timestamp with time zone, e.g. 2026-01-31T23:59:59Z.";
    }
    const trimmedLimit = limit.trim();
    if (trimmedLimit !== "") {
      const parsed = Number(trimmedLimit);
      if (!/^\d+$/.test(trimmedLimit) || !Number.isInteger(parsed) || parsed < 1 || parsed > 1000) {
        found.limit = "Enter a whole number from 1 to 1000.";
      }
    }
    return found;
  };

  return (
    <div className="stack-wide">
      <div>
        <div className="toolbar" role="search">
          <SearchField param="zone" label="Zone" placeholder="Whole zone name" />
        </div>
        {unavailable ? (
          <Notice tone="info" title="Query log cannot be read here">
            <p>
              <Data sentence value={errorMessage(pages.error)} />
            </p>
            <p>
              Read logged queries at their configured destination (such as syslog or standard
              output), or add <code>file</code> to <code>log.query</code> to view them here.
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
      </div>

      {!unavailable && (
        <section aria-labelledby="export-queries" className="card stack">
          <div>
            <h2 id="export-queries">Export query log</h2>
            <p className="muted">
              {zone === "" ? (
                "Download matching entries from this server as NDJSON or CSV. Use the Zone filter above to restrict the export to a single zone."
              ) : (
                <>
                  Download matching entries for zone{" "}
                  <code>
                    <Data value={zone} />
                  </code>{" "}
                  as NDJSON or CSV.
                </>
              )}
            </p>
          </div>
          <form
            noValidate
            className="stack"
            onSubmit={(e) => {
              e.preventDefault();
              const found = validateExport();
              setExportErrors(found);
              exportAction.clear();
              if (Object.keys(found).length === 0) exportAction.run();
            }}
          >
            <div className="form-grid">
              <SelectField
                label="Format"
                value={format}
                options={[
                  { value: "ndjson", label: "NDJSON (.ndjson)" },
                  { value: "csv", label: "CSV (.csv)" },
                ]}
                onChange={(value) => {
                  setFormat(value as "ndjson" | "csv");
                }}
              />
              <TextField
                code
                label="Query name"
                placeholder="www.example.net"
                value={exportName}
                onChange={setExportName}
              />
              <TextField
                code
                label="Record type"
                placeholder="AAAA"
                value={exportType}
                onChange={(value) => {
                  setExportType(value);
                  if ("type" in exportErrors) {
                    setExportErrors((prev) =>
                      Object.fromEntries(Object.entries(prev).filter(([k]) => k !== "type")),
                    );
                  }
                }}
                error={exportErrors.type}
              />
              <TextField
                code
                label="Response code"
                placeholder="NOERROR"
                value={exportRcode}
                onChange={(value) => {
                  setExportRcode(value);
                  if ("rcode" in exportErrors) {
                    setExportErrors((prev) =>
                      Object.fromEntries(Object.entries(prev).filter(([k]) => k !== "rcode")),
                    );
                  }
                }}
                error={exportErrors.rcode}
              />
              <SelectField
                label="Transport"
                value={exportTransport}
                options={[
                  { value: "", label: "All" },
                  { value: "udp", label: "UDP" },
                  { value: "tcp", label: "TCP" },
                  { value: "dot", label: "DoT" },
                  { value: "doh", label: "DoH" },
                  { value: "doh-h3", label: "DoH (HTTP/3)" },
                  { value: "doq", label: "DoQ" },
                ]}
                onChange={(value) => {
                  setExportTransport(value as "" | NonNullable<QueryExportFilter["transport"]>);
                }}
              />
              <TextField
                code
                label="Since (UTC)"
                placeholder="2026-01-31T00:00:00Z"
                value={since}
                onChange={(value) => {
                  setSince(value);
                  if ("since" in exportErrors) {
                    setExportErrors((prev) =>
                      Object.fromEntries(Object.entries(prev).filter(([k]) => k !== "since")),
                    );
                  }
                }}
                error={exportErrors.since}
              />
              <TextField
                code
                label="Until (UTC)"
                placeholder="2026-01-31T23:59:59Z"
                value={until}
                onChange={(value) => {
                  setUntil(value);
                  if ("until" in exportErrors) {
                    setExportErrors((prev) =>
                      Object.fromEntries(Object.entries(prev).filter(([k]) => k !== "until")),
                    );
                  }
                }}
                error={exportErrors.until}
              />
              <TextField
                code
                label="Limit"
                inputMode="numeric"
                hint="1 to 1000 entries."
                value={limit}
                onChange={(value) => {
                  setLimit(value);
                  if ("limit" in exportErrors) {
                    setExportErrors((prev) =>
                      Object.fromEntries(Object.entries(prev).filter(([k]) => k !== "limit")),
                    );
                  }
                }}
                error={exportErrors.limit}
              />
            </div>
            <ActionError title="Could not export query log" error={exportAction.error} />
            <div>
              <Button type="submit" look="primary" isPending={exportAction.pending}>
                Export queries
              </Button>
            </div>
          </form>
        </section>
      )}
    </div>
  );
}
