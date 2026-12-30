import { useState } from "react";
import { Link, useSearchParams } from "react-router";
import { api, ApiError, errorMessage } from "../api/client";
import { isProblem } from "../api/problem";
import type {
  SearchMatchMode,
  SearchRecordMatch,
  SearchRecordsPage,
  SearchScope,
  SearchSource,
} from "../api/types";
import { allRecordTypes, canonicalType } from "../dns/records";
import { useResource } from "../hooks/useResource";
import { Page } from "../layout/Page";
import { LoadError, Loading } from "../ui/Async";
import { Badge } from "../ui/Badge";
import { Button } from "../ui/Button";
import { Data } from "../ui/Data";
import { Checkbox, SelectField, TextField } from "../ui/fields";
import { Notice } from "../ui/Notice";
import { PaginationBar } from "../ui/PaginationBar";
import { parsePerPageParam, SEARCH_PER_PAGE_OPTIONS } from "../ui/preferences";
import { Cell, HeaderCell, Row, Table } from "../ui/Table";
import { keyOf } from "../untrusted";
import { groupRecordHref, searchMatchHref } from "./navigationLinks";
import { zonePath } from "./zone/path";

const MATCH_OPTIONS: readonly { value: SearchMatchMode; label: string }[] = [
  { value: "auto", label: "Auto" },
  { value: "exact", label: "Exact FQDN" },
  { value: "substring", label: "Substring" },
  { value: "wildcard", label: "Wildcard (*, ?)" },
  { value: "regex", label: "Regex (RE2)" },
];

const SCOPE_OPTIONS: readonly { value: SearchScope; label: string }[] = [
  { value: "name", label: "Name" },
  { value: "value", label: "Value" },
  { value: "both", label: "Both" },
];

const SOURCE_OPTIONS: readonly { value: SearchSource; label: string }[] = [
  { value: "all", label: "All sources" },
  { value: "direct", label: "Direct" },
  { value: "group", label: "Group" },
  { value: "generate", label: "$GENERATE" },
];

const MATCH_LABELS: Record<SearchMatchMode, string> = {
  auto: "Auto",
  exact: "Exact FQDN",
  substring: "Substring",
  wildcard: "Wildcard",
  regex: "Regex (RE2)",
};

function parseMatchMode(raw: string | null): SearchMatchMode {
  return raw === "exact" || raw === "substring" || raw === "wildcard" || raw === "regex"
    ? raw
    : "auto";
}

function parseScope(raw: string | null): SearchScope {
  return raw === "value" || raw === "both" ? raw : "name";
}

function parseSource(raw: string | null): SearchSource {
  return raw === "direct" || raw === "group" || raw === "generate" ? raw : "all";
}

function parsePositivePage(raw: string | null): number {
  if (raw === null) return 1;
  const trimmed = raw.trim();
  if (!/^[1-9]\d{0,6}$/.test(trimmed)) return 1;
  const n = Number(trimmed);
  return n >= 1 && n <= 1_000_000 ? n : 1;
}

/** Dedicated global cross-zone record search screen (/search; specs/024 §3). */
export function SearchPage() {
  const [params, setParams] = useSearchParams();

  const q = (params.get("q") ?? "").trim();
  const match = parseMatchMode(params.get("match"));
  const scope = parseScope(params.get("scope"));
  const type = canonicalType(params.get("type") ?? "");
  const zone = (params.get("zone") ?? "").trim();
  const view = (params.get("view") ?? "").trim();
  const source = parseSource(params.get("source"));
  const includeDisabled = params.get("include_disabled") !== "false";
  const page = parsePositivePage(params.get("page"));
  const perPageParsed = parsePerPageParam(params.get("per_page"), 500, false);
  const perPage = typeof perPageParsed === "number" ? perPageParsed : 50;

  const [queryInput, setQueryInput] = useState(q);
  const [zoneInput, setZoneInput] = useState(zone);
  const [viewInput, setViewInput] = useState(view);
  const [synced, setSynced] = useState({ q, zone, view });
  if (synced.q !== q || synced.zone !== zone || synced.view !== view) {
    setSynced({ q, zone, view });
    setQueryInput(q);
    setZoneInput(zone);
    setViewInput(view);
  }

  const updateParams = (updates: Record<string, string | undefined>, resetPage = true) => {
    setParams(
      (previous) => {
        const next = new URLSearchParams(previous);
        for (const [k, v] of Object.entries(updates)) {
          if (v === undefined || v === "") next.delete(k);
          else next.set(k, v);
        }
        if (resetPage) next.delete("page");
        return next;
      },
      { replace: true },
    );
  };

  const searchRes = useResource<SearchRecordsPage | null>(
    q === ""
      ? "search-records/empty"
      : `search-records/${q}/${match}/${scope}/${type}/${zone}/${view}/${source}/${String(includeDisabled)}/${String(page)}/${String(perPage)}`,
    (signal) =>
      q === ""
        ? Promise.resolve(null)
        : api.searchRecords(
            {
              q,
              match,
              scope,
              type: type !== "" ? type : undefined,
              zone: zone !== "" ? zone : undefined,
              view: view !== "" ? view : undefined,
              source,
              includeDisabled,
              page,
              perPage,
            },
            signal,
          ),
  );

  const invalidRegexError =
    searchRes.error instanceof ApiError && isProblem(searchRes.error.problem, "invalid_regex")
      ? searchRes.error
      : undefined;

  const data = searchRes.data;
  const items = data?.items;
  const totalCount = data?.total_count ?? 0;
  const totalPages = data?.total_pages ?? (totalCount === 0 ? 0 : Math.ceil(totalCount / perPage));

  return (
    <Page
      title="Search records"
      actions={
        <Link className="button button-plain" to="/tree">
          Domain tree
        </Link>
      }
    >
      <form
        className="card stack search-form"
        role="search"
        aria-label="Global record search filters"
        onSubmit={(e) => {
          e.preventDefault();
          updateParams({
            q: queryInput.trim(),
            zone: zoneInput.trim(),
            view: viewInput.trim(),
          });
        }}
      >
        <div className="search-primary-row">
          <TextField
            type="search"
            code
            label="Query"
            placeholder="www.example.com, *.api.example.com, or /^web-[0-9]+\./"
            hint="In Auto mode, /pattern/ runs RE2 regex and * or ? runs wildcard matching."
            value={queryInput}
            onChange={setQueryInput}
          />
          <Button type="submit" look="primary" isPending={searchRes.loading && q !== ""}>
            Search
          </Button>
        </div>

        <div className="form-grid">
          <SelectField
            label="Match mode"
            value={match}
            options={MATCH_OPTIONS}
            onChange={(value) => {
              updateParams({ match: value === "auto" ? undefined : value });
            }}
          />
          <SelectField
            label="Scope"
            value={scope}
            options={SCOPE_OPTIONS}
            onChange={(value) => {
              updateParams({ scope: value === "name" ? undefined : value });
            }}
          />
          <SelectField
            label="Type"
            value={type}
            options={[
              { value: "", label: "All types" },
              ...allRecordTypes.map((t) => ({ value: t.type, label: t.type })),
            ]}
            onChange={(value) => {
              updateParams({ type: value });
            }}
          />
          <SelectField
            label="Source"
            value={source}
            options={SOURCE_OPTIONS}
            onChange={(value) => {
              updateParams({ source: value === "all" ? undefined : value });
            }}
          />
          <TextField
            code
            label="Zone"
            placeholder="All visible zones"
            value={zoneInput}
            onChange={setZoneInput}
          />
          <TextField
            code
            label="View"
            placeholder="@default or view name"
            value={viewInput}
            onChange={setViewInput}
          />
        </div>

        <div className="row">
          <Checkbox
            label="Include disabled"
            checked={includeDisabled}
            onChange={(checked) => {
              updateParams({ include_disabled: checked ? undefined : "false" });
            }}
          />
          {(q !== "" ||
            match !== "auto" ||
            scope !== "name" ||
            type !== "" ||
            zone !== "" ||
            view !== "" ||
            source !== "all" ||
            !includeDisabled) && (
            <Button
              small
              look="quiet"
              onPress={() => {
                setQueryInput("");
                setZoneInput("");
                setViewInput("");
                setParams(new URLSearchParams(), { replace: true });
              }}
            >
              Reset filters
            </Button>
          )}
        </div>
      </form>

      {q === "" && (
        <div className="empty stack">
          <p>
            Search records across all zones, views, record groups, and dynamic{" "}
            <code>$GENERATE</code> rules visible to your account.
          </p>
          <p className="muted">
            Examples: <code>www.example.net</code> (exact or substring), <code>*.example.net</code>{" "}
            (wildcard), <code>/^host-[0-9]+\./</code> (RE2 regex), or switch Scope to{" "}
            <strong>Value</strong> to find which domains point to an IP address.
          </p>
        </div>
      )}

      {q !== "" && invalidRegexError !== undefined && !searchRes.loading && (
        <Notice tone="danger" alert title="Invalid regular expression">
          <p>
            <Data sentence value={errorMessage(invalidRegexError)} />
          </p>
          <p className="muted">
            Global search uses Go RE2 linear regular expressions (lookaheads and backreferences are
            not supported).
          </p>
        </Notice>
      )}

      {q !== "" &&
        searchRes.error !== undefined &&
        invalidRegexError === undefined &&
        !searchRes.loading && (
          <LoadError what="search results" error={searchRes.error} onRetry={searchRes.reload} />
        )}

      {q !== "" && data === undefined && searchRes.loading && <Loading what="search results" />}

      {q !== "" && data !== null && data !== undefined && items !== undefined && (
        <>
          <p className="muted search-mode-meta">
            Effective match mode: <strong>{MATCH_LABELS[data.effective_match_mode]}</strong>
          </p>

          {totalCount === 0 && page === 1 ? (
            <div className="empty">
              <p>
                No visible records matched{" "}
                <code>
                  <Data value={q} />
                </code>
                .
              </p>
            </div>
          ) : (
            <>
              {items.length === 0 ? (
                <div className="empty">
                  <p>This page has no results.</p>
                </div>
              ) : (
                <Table
                  label="Search results"
                  columns={["FQDN", "Type", "Values", "Domain", "View", "Origin", "Status"]}
                >
                  {items.map((item, idx) => (
                    <SearchResultRow
                      key={`${item.kind}:${keyOf(item.fqdn ?? item.name)}:${item.type}:${item.zone !== null ? keyOf(item.zone) : (item.source_group ?? "")}:${item.view ?? ""}:${item.origin}:${String(idx)}`}
                      item={item}
                    />
                  ))}
                </Table>
              )}

              <PaginationBar
                what="results"
                singular="result"
                shownCount={items.length}
                totalCount={totalCount}
                page={page}
                perPage={perPage}
                totalPages={totalPages}
                truncated={data.truncated}
                options={SEARCH_PER_PAGE_OPTIONS}
                loading={searchRes.loading}
                onPageChange={(nextPage) => {
                  updateParams({ page: nextPage <= 1 ? undefined : String(nextPage) }, false);
                }}
                onPerPageChange={(nextPerPage) => {
                  updateParams({ per_page: String(nextPerPage) }, true);
                }}
              />
            </>
          )}
        </>
      )}
    </Page>
  );
}

function SearchResultRow({ item }: { item: SearchRecordMatch }) {
  const targetHref = searchMatchHref(item);
  const preview = item.records.slice(0, 3);
  const extraCount = Math.max(0, item.records.length - preview.length);

  return (
    <Row
      mark={
        item.disabled ? "inactive" : !item.active ? "inactive" : item.overridden ? "overridden" : ""
      }
    >
      <HeaderCell className="code">
        <Link to={targetHref}>
          <Data value={item.fqdn ?? item.name} />
        </Link>
        {item.exact_match === true && (
          <>
            {" "}
            <Badge tone="ok">Exact</Badge>
          </>
        )}
      </HeaderCell>
      <Cell label="Type" className="code cell-short">
        {item.type}
      </Cell>
      <Cell label="Values">
        <ul className="code-list">
          {preview.map((rec, i) => (
            <li key={i}>
              <Data value={rec} />
            </li>
          ))}
        </ul>
        <p className="row-note muted">
          TTL {item.ttl}s{extraCount > 0 ? ` · +${String(extraCount)} more` : ""}
        </p>
      </Cell>
      <Cell label="Domain" className="code">
        {item.kind === "group_record" ? (
          <span className="muted">Record group</span>
        ) : item.zone !== null ? (
          <Link to={zonePath(item.zone)}>
            <Data value={item.zone} />
          </Link>
        ) : (
          <span className="muted">—</span>
        )}
      </Cell>
      <Cell label="View">
        {item.kind === "group_record" ? (
          <span className="muted">—</span>
        ) : item.view === null ? (
          "Default"
        ) : (
          <code className="code">{item.view}</code>
        )}
      </Cell>
      <Cell label="Origin">
        <div className="row">
          {item.origin === "direct" && <Badge tone="neutral">Direct</Badge>}
          {item.origin === "group" && item.source_group !== null && (
            <Link to={groupRecordHref(item.source_group, item.name, item.type)}>
              <Badge tone="info">Group: {item.source_group}</Badge>
            </Link>
          )}
          {item.origin === "generate" && <Badge tone="ok">$GENERATE</Badge>}
          {item.origin === "template" && <Badge tone="neutral">Template</Badge>}
          {item.merged_from !== undefined && item.merged_from.length > 0 && (
            <Badge tone="info">Merged</Badge>
          )}
          {item.overridden && <Badge tone="neutral">Overridden</Badge>}
          {item.inherited_pair === true && <Badge tone="neutral">Inherited pair</Badge>}
        </div>
      </Cell>
      <Cell label="Status">
        {item.disabled ? (
          <Badge tone="warning">Disabled</Badge>
        ) : item.active ? (
          <Badge tone="ok">Active</Badge>
        ) : (
          <Badge tone="warning">Inactive</Badge>
        )}
      </Cell>
    </Row>
  );
}
