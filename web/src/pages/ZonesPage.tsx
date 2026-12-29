import { Link, useSearchParams } from "react-router";
import { api } from "../api/client";
import type { ZoneKind } from "../api/types";
import { usePages } from "../hooks/usePages";
import { isTenantAdmin } from "../layout/access";
import { Page } from "../layout/Page";
import { useAccount } from "../session/context";
import { PagesView } from "../ui/Async";
import { Badge } from "../ui/Badge";
import { Data } from "../ui/Data";
import { DnssecBadge } from "../ui/DnssecBadge";
import { SearchField } from "../ui/SearchField";
import { Cell, HeaderCell, Row, Table } from "../ui/Table";
import { Time } from "../ui/Timestamp";
import { keyOf } from "../untrusted";
import { zonePath } from "./zone/path";

const kindLabels: Record<Exclude<ZoneKind, "primary">, string> = {
  secondary: "Secondary",
  catalog: "Catalog",
  secondary_catalog: "Secondary catalog",
};

/** Zones the account can see, with search. */
export function ZonesPage() {
  const account = useAccount();
  const canCreate = account.administrator || isTenantAdmin(account);
  const [params] = useSearchParams();
  const search = params.get("search") ?? "";
  const pages = usePages(`zones/${search}`, (cursor, signal) => api.zones(search, cursor, signal));

  return (
    <Page
      title="Zones"
      actions={
        canCreate && (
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
        <SearchField code param="search" label="Find a zone" placeholder="Part of the name" />
      </div>
      <PagesView
        what="zones"
        pages={pages}
        empty={
          search !== "" ? (
            <p>
              No zone has{" "}
              <code>
                <Data value={search} />
              </code>{" "}
              in its name.
            </p>
          ) : canCreate ? (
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
                  {zone.kind !== "primary" && (
                    <>
                      {" "}
                      <Badge tone="neutral">{kindLabels[zone.kind]}</Badge>
                    </>
                  )}
                  {zone.disabled === true && (
                    <>
                      {" "}
                      <Badge tone="warning">Disabled</Badge>
                    </>
                  )}
                  {zone.tenant_id !== undefined &&
                    zone.tenant_id !== null &&
                    zone.tenant_id !== "" && (
                      <>
                        {" "}
                        <Badge tone="info">{zone.tenant_id}</Badge>
                      </>
                    )}
                  {zone.default_view_role === null && (
                    <>
                      {" "}
                      <Badge tone="neutral">Specific views</Badge>
                    </>
                  )}
                </HeaderCell>
                <Cell label="DNSSEC">
                  <DnssecBadge state={zone.dnssec} />
                </Cell>
                <Cell label="Record sets" className="number">
                  {zone.rrset_count}
                  {zone.inactive_rrset_count > 0 && (
                    <>
                      {" "}
                      <Badge tone="warning">{zone.inactive_rrset_count} inactive</Badge>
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
