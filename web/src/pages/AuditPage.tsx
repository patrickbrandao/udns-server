import { useSearchParams } from "react-router";
import { api } from "../api/client";
import { usePages } from "../hooks/usePages";
import { PagesView } from "../ui/Async";
import { Badge } from "../ui/Badge";
import { Data } from "../ui/Data";
import { origins } from "../ui/origins";
import { SearchField } from "../ui/SearchField";
import { Cell, HeaderCell, Row, Table } from "../ui/Table";
import { Time } from "../ui/Timestamp";

function useAccountFilter() {
  const [params] = useSearchParams();
  const field = (
    <div className="toolbar" role="search">
      <SearchField param="account" label="Account" placeholder="Whole user name" />
    </div>
  );
  return { account: (params.get("account") ?? "").trim(), field };
}

const nothing = (account: string) => (
  <p>{account === "" ? "Nothing was recorded yet." : "Nothing was recorded for this account."}</p>
);

/** Who changed accounts, zones, keys and servers. */
export function AuditPage() {
  const { account, field } = useAccountFilter();
  const pages = usePages(`audit/${account}`, (cursor, signal) =>
    api.audit(account, cursor, signal),
  );
  return (
    <>
      {field}
      <PagesView what="the audit log" pages={pages} empty={nothing(account)}>
        {(entries) => (
          <Table label="Audit log" columns={["Time", "Account", "Action", "Target", "From"]}>
            {entries.map((entry) => (
              <Row key={entry.id}>
                <HeaderCell>
                  <Time value={entry.time} />
                </HeaderCell>
                <Cell label="Account">
                  {entry.account === null ? (
                    <span className="muted">Not identified</span>
                  ) : (
                    <Data value={entry.account} />
                  )}
                </Cell>
                <Cell label="Action" className="code">
                  <Data value={entry.action} />
                </Cell>
                <Cell label="Target">
                  <span className="code">
                    <Data value={entry.target} />
                  </span>
                  {entry.detail !== null && (
                    <span className="muted">
                      {" "}
                      <Data value={entry.detail} />
                    </span>
                  )}
                </Cell>
                <Cell label="From">
                  {entry.ip !== null && (
                    <span className="code">
                      <Data value={entry.ip} />{" "}
                    </span>
                  )}
                  <span className="muted">{origins[entry.origin]}</span>
                </Cell>
              </Row>
            ))}
          </Table>
        )}
      </PagesView>
    </>
  );
}

/** Requests to the web interface and to the API. */
export function AccessPage() {
  const { account, field } = useAccountFilter();
  const pages = usePages(`access/${account}`, (cursor, signal) =>
    api.accessLog(account, cursor, signal),
  );
  return (
    <>
      {field}
      <PagesView what="the access log" pages={pages} empty={nothing(account)}>
        {(entries) => (
          <Table label="Access log" columns={["Time", "Account", "Address", "Request", "Result"]}>
            {entries.map((entry) => (
              <Row key={entry.id}>
                <HeaderCell>
                  <Time value={entry.time} />
                </HeaderCell>
                <Cell label="Account">
                  {entry.account === null ? (
                    <span className="muted">Nobody signed in</span>
                  ) : (
                    <Data value={entry.account} />
                  )}
                </Cell>
                <Cell label="Address" className="code">
                  <Data value={entry.ip} />
                </Cell>
                <Cell label="Request" className="code">
                  <span>
                    <Data value={entry.method} /> <Data value={entry.route} />
                  </span>
                </Cell>
                <Cell label="Result">
                  <Badge tone={entry.status < 400 ? "ok" : "danger"}>{entry.status}</Badge>
                </Cell>
              </Row>
            ))}
          </Table>
        )}
      </PagesView>
    </>
  );
}
