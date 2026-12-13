import { Link, useSearchParams } from "react-router";
import { api } from "../api/client";
import { useDebounced } from "../hooks/useDebounced";
import { usePages } from "../hooks/usePages";
import { Page } from "../layout/Page";
import { useAccount } from "../session/context";
import { PagesView } from "../ui/Async";
import { Badge } from "../ui/Badge";
import { Data } from "../ui/Data";
import { DnssecBadge } from "../ui/DnssecBadge";
import { TextField } from "../ui/fields";
import { Cell, HeaderCell, Row, Table } from "../ui/Table";
import { Time } from "../ui/Timestamp";
import { keyOf } from "../untrusted";
import { zonePath } from "./zone/path";

/** Zones the account can see, with search. */
export function ZonesPage() {
  const { administrator } = useAccount();
  const [params, setParams] = useSearchParams();
  const search = params.get("search") ?? "";
  const settled = useDebounced(search);
  const pages = usePages(`zones/${settled}`, (cursor, signal) =>
    api.zones(settled, cursor, signal),
  );

  return (
    <Page
      title="Zones"
      actions={
        administrator && (
          <>
            <Link className="button button-primary" to="/zones/new">
              New zone
            </Link>
            <Link className="button button-plain" to="/zones/new-reverse">
              New reverse zone
            </Link>
          </>
        )
      }
    >
      <div className="toolbar" role="search">
        <TextField
          code
          type="search"
          label="Find a zone"
          placeholder="Part of the name"
          value={search}
          onChange={(value) => {
            setParams(value === "" ? {} : { search: value }, { replace: true });
          }}
        />
      </div>
      <PagesView
        what="zones"
        pages={pages}
        empty={
          settled !== "" ? (
            <p>
              No zone has{" "}
              <code>
                <Data value={settled} />
              </code>{" "}
              in its name.
            </p>
          ) : administrator ? (
            <p>
              There are no zones yet. <Link to="/zones/new">Create the first one</Link>.
            </p>
          ) : (
            <p>No zone was assigned to your account yet. Ask an administrator for access.</p>
          )
        }
      >
        {(zones) => (
          <Table label="Zones" columns={["Zone", "DNSSEC", "Record sets", "Your role", "Changed"]}>
            {zones.map((zone) => (
              <Row key={keyOf(zone.name)}>
                <HeaderCell className="code">
                  <Link to={zonePath(zone.name)}>
                    <Data value={zone.name} />
                  </Link>
                </HeaderCell>
                <Cell label="DNSSEC">
                  <DnssecBadge state={zone.dnssec} />
                </Cell>
                <Cell label="Record sets" className="number">
                  {zone.rrsets}
                  {zone.inactive > 0 && (
                    <>
                      {" "}
                      <Badge tone="warning">{zone.inactive} inactive</Badge>
                    </>
                  )}
                </Cell>
                <Cell label="Your role">{zone.role}</Cell>
                <Cell label="Changed">
                  <Time value={zone.updated_at} />
                </Cell>
              </Row>
            ))}
          </Table>
        )}
      </PagesView>
    </Page>
  );
}
