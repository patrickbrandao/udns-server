import { useId } from "react";
import { Button } from "./Button";
import { Notice } from "./Notice";
import { PER_PAGE_OPTIONS } from "./preferences";

export interface PaginationBarProps {
  /** Plural noun for summary, e.g. "zones", "record sets", "record groups", "results". */
  what: string;
  /** Singular noun when count is 1, e.g. "zone", "record set", "record group", "result". */
  singular: string;
  /** Number of items rendered in the current page response. */
  shownCount: number;
  /** Exact total matching items returned by the API (`total_count`). */
  totalCount: number;
  /** Active 1-based page number. */
  page: number;
  /** Active items-per-page choice (number or "all"). */
  perPage: number | "all";
  /** Total pages reported by the server. */
  totalPages: number;
  /** True when the server capped list-all or search results. */
  truncated?: boolean;
  /** Available page-size options (default: 25..1000 and All). */
  options?: readonly (number | "all")[];
  /** True while loading the next page. */
  loading?: boolean;
  onPageChange: (page: number) => void;
  onPerPageChange: (perPage: number | "all") => void;
  /** Optional handler offered inside the truncation warning to switch out of All mode. */
  onSwitchToPaginated?: () => void;
}

/** Builds a compact page sequence with ellipses around the active page (at most 7 buttons). */
export function pageWindow(current: number, total: number): (number | "ellipsis")[] {
  if (total <= 7) {
    return Array.from({ length: total }, (_, i) => i + 1);
  }
  const out: (number | "ellipsis")[] = [1];
  const start = Math.max(2, current - 1);
  const end = Math.min(total - 1, current + 1);
  if (start > 2) out.push("ellipsis");
  for (let p = start; p <= end; p++) out.push(p);
  if (end < total - 1) out.push("ellipsis");
  out.push(total);
  return out;
}

/** Configurable pagination bar with items-per-page selector, summary, page jumps, and All-mode truncation warning. */
export function PaginationBar({
  what,
  singular,
  shownCount,
  totalCount,
  page,
  perPage,
  totalPages,
  truncated = false,
  options = PER_PAGE_OPTIONS,
  loading = false,
  onPageChange,
  onPerPageChange,
  onSwitchToPaginated,
}: PaginationBarProps) {
  const selectId = useId();
  const noun = totalCount === 1 ? singular : what;
  const effectiveTotalPages = Math.max(totalPages, 1);

  let summary: string;
  if (totalCount === 0) {
    summary = `0 ${what}.`;
  } else if (perPage === "all") {
    summary = truncated
      ? `Showing first ${shownCount.toLocaleString("en-US")} of ${totalCount.toLocaleString("en-US")} ${noun} (limit reached).`
      : `Showing all ${totalCount.toLocaleString("en-US")} ${noun}.`;
  } else if (shownCount === 0) {
    summary = `Page ${String(page)} of ${String(effectiveTotalPages)} (${totalCount.toLocaleString("en-US")} ${noun} total).`;
  } else {
    const start = (page - 1) * perPage + 1;
    const end = Math.min(start + shownCount - 1, totalCount);
    summary = `Showing ${start.toLocaleString("en-US")}–${end.toLocaleString("en-US")} of ${totalCount.toLocaleString("en-US")} ${noun}.`;
  }

  const selectValue = String(perPage);
  const selectOptions = options.some((opt) => String(opt) === selectValue)
    ? options
    : [...options, perPage];

  const showNav = perPage !== "all" && totalPages > 1;
  const pages = showNav ? pageWindow(Math.min(page, totalPages), totalPages) : [];

  return (
    <div className="pagination-wrap">
      {truncated && (
        <Notice tone="warning" title="Result limit reached">
          <p>
            Showing only the first {shownCount.toLocaleString("en-US")} of{" "}
            {totalCount.toLocaleString("en-US")} matching {noun}. Narrow your search with filters
            {onSwitchToPaginated !== undefined
              ? " or switch back to paginated pages to inspect every entry."
              : "."}
          </p>
          {onSwitchToPaginated !== undefined && (
            <Button small onPress={onSwitchToPaginated}>
              Switch to paginated view
            </Button>
          )}
        </Notice>
      )}

      <div className="pagination-bar">
        <span className="pagination-summary" role="status">
          {summary}
        </span>

        <div className="pagination-controls">
          <div className="pagination-size">
            <label htmlFor={selectId}>Items per page</label>
            <select
              id={selectId}
              className="input pagination-select"
              value={selectValue}
              disabled={loading}
              onChange={(e) => {
                const raw = e.target.value;
                onPerPageChange(raw === "all" ? "all" : Number(raw));
              }}
            >
              {selectOptions.map((opt) => (
                <option key={String(opt)} value={String(opt)}>
                  {opt === "all" ? "All" : String(opt)}
                </option>
              ))}
            </select>
          </div>

          {showNav && (
            <nav className="pagination-nav" aria-label={`${what} pagination`}>
              <Button
                small
                aria-label="First page"
                isDisabled={page <= 1 || loading}
                onPress={() => {
                  onPageChange(1);
                }}
              >
                First
              </Button>
              <Button
                small
                aria-label="Previous page"
                isDisabled={page <= 1 || loading}
                onPress={() => {
                  onPageChange(Math.max(1, page - 1));
                }}
              >
                Previous
              </Button>
              {pages.map((entry, idx) =>
                entry === "ellipsis" ? (
                  <span
                    key={`ellipsis-${String(idx)}`}
                    className="pagination-ellipsis"
                    aria-hidden="true"
                  >
                    <svg className="icon pagination-ellipsis-icon" viewBox="0 0 16 16">
                      <circle cx="3" cy="8" r="1.2" />
                      <circle cx="8" cy="8" r="1.2" />
                      <circle cx="13" cy="8" r="1.2" />
                    </svg>
                  </span>
                ) : (
                  <Button
                    key={entry}
                    small
                    look={entry === page ? "primary" : "plain"}
                    aria-label={`Page ${String(entry)}`}
                    {...(entry === page ? { "aria-current": "page" as const } : {})}
                    isDisabled={loading}
                    onPress={() => {
                      if (entry !== page) onPageChange(entry);
                    }}
                  >
                    {entry}
                  </Button>
                ),
              )}
              <Button
                small
                aria-label="Next page"
                isDisabled={page >= totalPages || loading}
                onPress={() => {
                  onPageChange(Math.min(totalPages, page + 1));
                }}
              >
                Next
              </Button>
              <Button
                small
                aria-label="Last page"
                isDisabled={page >= totalPages || loading}
                onPress={() => {
                  onPageChange(totalPages);
                }}
              >
                Last
              </Button>
            </nav>
          )}
        </div>
      </div>
    </div>
  );
}
