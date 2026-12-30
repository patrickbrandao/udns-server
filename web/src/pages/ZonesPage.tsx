import { Link, Navigate, useNavigate, useSearchParams } from "react-router";
import { api } from "../api/client";
import type { ZoneCompact, ZoneKind } from "../api/types";
import { useListPagination, usePaginated } from "../hooks/useListPagination";
import { isTenantAdmin } from "../layout/access";
import { Page } from "../layout/Page";
import { useAccount } from "../session/context";
import { LoadError, Loading } from "../ui/Async";
import { Badge } from "../ui/Badge";
import { Button } from "../ui/Button";
import { Data } from "../ui/Data";
import { DnssecBadge } from "../ui/DnssecBadge";
import { PaginationBar } from "../ui/PaginationBar";
import { readZonesViewPreference, writeZonesViewPreference } from "../ui/preferences";
import { SearchField } from "../ui/SearchField";
import { Cell, HeaderCell, Row, Table } from "../ui/Table";
import { Time } from "../ui/Timestamp";
import { VirtualRows } from "../ui/VirtualList";
import { keyOf } from "../untrusted";
import { zonePath } from "./zone/path";

const kindLabels: Record<Exclude<ZoneKind, "primary">, string> = {
  secondary: "Secondary",
  catalog: "Catalog",
  secondary_catalog: "Secondary catalog",
};

/** Zones the account can see, with configurable pagination, All-mode virtualization, and List|Tree toggle. */
export function ZonesPage() {
  const account = useAccount();
  const navigate = useNavigate();
  const canCreate = account.administrator || isTenantAdmin(account);
  const [params] = useSearchParams();
  const search = params.get("search") ?? "";
  const { page, perPage, setPage, setPerPage } = useListPagination("zones", 100);

  const shouldRedirectToTree = params.toString() === "" && readZonesViewPreference() === "tree";

  const list = usePaginated<ZoneCompact>(
    shouldRedirectToTree
      ? "zones-redirect/tree"
      : `zones/${search}/${String(page)}/${String(perPage)}`,
    (signal) =>
      shouldRedirectToTree
        ? Promise.resolve({ items: [], next_cursor: null, total_count: 0 })
        : api.listZonesCompact(
            {
              search,
              ...(perPage === "all" ? { perPage: "all" } : { page, perPage }),
            },
            signal,
          ),
  );

  if (shouldRedirectToTree) {
    return <Navigate to="/tree" replace />;
  }

  const zones = list.items;

  return (
    <Page
      title="Zones"
      actions={
        <>
          <div className="view-switch" role="group" aria-label="Zones view">
            <Button
              small
              look="primary"
              aria-pressed={true}
              onPress={() => {
                writeZonesViewPreference("list");
              }}
            >
              List
            </Button>
            <Button
              small
              look="plain"
              aria-pressed={false}
              onPress={() => {
                writeZonesViewPreference("tree");
                void navigate("/tree");
              }}
            >
              Tree
            </Button>
          </div>
          {canCreate && (
            <>
              <Link className="button button-primary" to="/zones/new">
                New zone
              </Link>
              <Link className="button button-plain" to="/zones/new-reverse">
                New reverse zone
              </Link>
            </>
          )}
        </>
      }
    >
      <div className="toolbar" role="search">
        <SearchField code param="search" label="Find a zone" placeholder="Part of the name" />
      </div>

      {list.error !== undefined && !list.loading && (
        <LoadError what="zones" error={list.error} onRetry={list.reload} />
      )}
      {zones === undefined && list.loading && <Loading what="zones" />}
      {zones !== undefined && list.totalCount === 0 && page === 1 && (
        <div className="empty">
          {search !== "" ? (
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
          )}
        </div>
      )}
      {zones !== undefined && (list.totalCount > 0 || page > 1) && (
        <>
          {zones.length === 0 ? (
            <div className="empty">
              <p>This page has no zones.</p>
            </div>
          ) : (
            <Table
              label="Zones"
              columns={["Zone", "DNSSEC", "Record sets", "Your role", "Changed"]}
            >
              <VirtualRows
                items={zones}
                enabled={perPage === "all"}
                colSpan={5}
                renderRow={(zone) => (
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
                      {zone.disabled && (
                        <>
                          {" "}
                          <Badge tone="warning">Disabled</Badge>
                        </>
                      )}
                      {zone.tenant_id !== null && zone.tenant_id !== "" && (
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
                )}
              />
            </Table>
          )}
          <PaginationBar
            what="zones"
            singular="zone"
            shownCount={zones.length}
            totalCount={list.totalCount}
            page={page}
            perPage={perPage}
            totalPages={list.totalPages}
            truncated={list.truncated}
            loading={list.loading}
            onPageChange={setPage}
            onPerPageChange={setPerPage}
            onSwitchToPaginated={() => {
              setPerPage(100);
            }}
          />
        </>
      )}
    </Page>
  );
}
