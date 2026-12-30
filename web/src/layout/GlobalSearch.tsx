import { useEffect, useRef, useState } from "react";
import { Link, useNavigate } from "react-router";
import { api, ApiError, errorMessage } from "../api/client";
import { isProblem } from "../api/problem";
import type { SearchRecordMatch } from "../api/types";
import { searchMatchHref } from "../pages/navigationLinks";
import { Badge } from "../ui/Badge";
import { Data } from "../ui/Data";
import { keyOf } from "../untrusted";

const DEBOUNCE_MS = 200;
const SUGGESTION_LIMIT = 8;

interface SearchSuggestionState {
  query: string;
  items: SearchRecordMatch[];
  totalCount: number;
  loading: boolean;
  error: unknown;
}

function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
  return target.isContentEditable;
}

/**
 * Global record search bar mounted in the header across every authenticated screen (specs/024 §3).
 *
 * Supports `/` (outside text inputs) and `Ctrl+K` / `Cmd+K` shortcuts, debounced instant suggestions
 * with strict in-flight `AbortController` cancellation, and direct deep-linking or navigation to `/search`.
 */
export function GlobalSearch() {
  const navigate = useNavigate();
  const [queryText, setQueryText] = useState("");
  const [open, setOpen] = useState(false);
  const [state, setState] = useState<SearchSuggestionState>({
    query: "",
    items: [],
    totalCount: 0,
    loading: false,
    error: undefined,
  });

  const containerRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  // Global keyboard shortcuts: `/` outside inputs and `Ctrl+K` / `Cmd+K`.
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (document.querySelector(".overlay") !== null) return;
      const isCmdK = (e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k";
      const isSlash =
        e.key === "/" && !e.ctrlKey && !e.metaKey && !e.altKey && !isEditableTarget(e.target);
      if (isCmdK || isSlash) {
        e.preventDefault();
        inputRef.current?.focus();
        inputRef.current?.select();
        setOpen(true);
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("keydown", onKeyDown);
    };
  }, []);

  // Close dropdown on outside click.
  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: PointerEvent) => {
      if (
        containerRef.current !== null &&
        e.target instanceof Node &&
        !containerRef.current.contains(e.target)
      ) {
        setOpen(false);
        abortRef.current?.abort();
        abortRef.current = null;
      }
    };
    document.addEventListener("pointerdown", onPointerDown);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown);
    };
  }, [open]);

  const trimmed = queryText.trim();

  // Debounced instant search with strict AbortController cancellation.
  useEffect(() => {
    abortRef.current?.abort();
    abortRef.current = null;
    if (!open || trimmed === "") return;

    const timer = setTimeout(() => {
      const controller = new AbortController();
      abortRef.current = controller;
      api.searchRecords({ q: trimmed, limit: SUGGESTION_LIMIT }, controller.signal).then(
        (res) => {
          if (controller.signal.aborted) return;
          setState({
            query: trimmed,
            items: res.items,
            totalCount: res.total_count,
            loading: false,
            error: undefined,
          });
        },
        (error: unknown) => {
          if (controller.signal.aborted) return;
          setState({
            query: trimmed,
            items: [],
            totalCount: 0,
            loading: false,
            error,
          });
        },
      );
    }, DEBOUNCE_MS);

    return () => {
      clearTimeout(timer);
      abortRef.current?.abort();
      abortRef.current = null;
    };
  }, [open, trimmed]);

  const closeAndAbort = () => {
    setOpen(false);
    abortRef.current?.abort();
    abortRef.current = null;
  };

  const showDropdown = open && trimmed !== "";
  const isCurrent = state.query === trimmed;
  const isLoading = showDropdown && (!isCurrent || state.loading);
  const items = isCurrent ? state.items : [];
  const totalCount = isCurrent ? state.totalCount : 0;
  const error = isCurrent ? state.error : undefined;
  const invalidRegex = error instanceof ApiError && isProblem(error.problem, "invalid_regex");
  const fullSearchHref = trimmed === "" ? "/search" : `/search?q=${encodeURIComponent(trimmed)}`;

  return (
    <div ref={containerRef} className="global-search">
      <form
        role="search"
        aria-label="Global record search"
        onSubmit={(e) => {
          e.preventDefault();
          closeAndAbort();
          void navigate(fullSearchHref);
        }}
      >
        <input
          ref={inputRef}
          type="search"
          className="global-search-input"
          aria-label="Search all records (shortcut / or Ctrl+K)"
          placeholder="Search records… (/)"
          autoCapitalize="none"
          autoCorrect="off"
          autoComplete="off"
          spellCheck={false}
          value={queryText}
          onFocus={() => {
            if (trimmed !== "") setOpen(true);
          }}
          onChange={(e) => {
            const next = e.target.value;
            setQueryText(next);
            const nextTrimmed = next.trim();
            if (nextTrimmed === "") {
              closeAndAbort();
              setState({ query: "", items: [], totalCount: 0, loading: false, error: undefined });
            } else {
              setOpen(true);
              setState((prev) => ({ ...prev, loading: true, error: undefined }));
            }
          }}
          onKeyDown={(e) => {
            if (e.key === "Escape") {
              e.preventDefault();
              closeAndAbort();
            }
          }}
        />
      </form>

      {showDropdown && (
        <div className="global-search-dropdown" role="region" aria-label="Quick search results">
          {isLoading && (
            <p className="global-search-status" role="status">
              Searching…
            </p>
          )}
          {!isLoading && error !== undefined && (
            <p className="global-search-error" role="alert">
              {invalidRegex ? "Invalid regular expression: " : "Search failed: "}
              <Data sentence value={errorMessage(error)} />
            </p>
          )}
          {!isLoading && error === undefined && items.length === 0 && (
            <p className="global-search-status" role="status">
              No matching records found.
            </p>
          )}
          {!isLoading && error === undefined && items.length > 0 && (
            <ul className="global-search-list">
              {items.map((match, i) => (
                <li
                  key={`${match.kind}:${keyOf(match.fqdn ?? match.name)}:${match.type}:${match.zone !== null ? keyOf(match.zone) : (match.source_group ?? "")}:${match.view ?? ""}:${String(i)}`}
                >
                  <Link
                    to={searchMatchHref(match)}
                    className="global-search-item"
                    onClick={closeAndAbort}
                  >
                    <span className="global-search-head">
                      <code className="code">
                        <Data value={match.fqdn ?? match.name} />
                      </code>
                      <Badge tone="neutral">{match.type}</Badge>
                      {match.origin === "direct" && <Badge tone="neutral">Direct</Badge>}
                      {match.origin === "group" && match.source_group !== null && (
                        <Badge tone="info">Group: {match.source_group}</Badge>
                      )}
                      {match.origin === "generate" && <Badge tone="ok">$GENERATE</Badge>}
                      {match.origin === "template" && <Badge tone="neutral">Template</Badge>}
                    </span>
                    <span className="global-search-meta">
                      {match.records[0] !== undefined && (
                        <code className="code">
                          <Data value={match.records[0]} />
                        </code>
                      )}
                      <span className="muted">
                        {match.kind === "group_record" ? (
                          `Record group ${match.source_group ?? ""}`
                        ) : match.zone !== null ? (
                          <>
                            <Data value={match.zone} />
                            {match.view !== null ? ` · view ${match.view}` : ""}
                          </>
                        ) : null}
                      </span>
                    </span>
                  </Link>
                </li>
              ))}
            </ul>
          )}
          <div className="global-search-footer">
            <Link to={fullSearchHref} className="global-search-all" onClick={closeAndAbort}>
              {totalCount > items.length
                ? `View all ${totalCount.toLocaleString("en-US")} results in Search`
                : "View all results in Search"}
            </Link>
          </div>
        </div>
      )}
    </div>
  );
}
