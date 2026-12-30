import { useCallback } from "react";
import { useSearchParams } from "react-router";
import type { Page } from "../api/types";
import {
  parsePerPageChoice,
  parsePerPageParam,
  readPerPagePreference,
  writePerPagePreference,
  type PerPageChoice,
  type PerPageScreen,
} from "../ui/preferences";
import { useResource } from "./useResource";

export interface ListPaginationState {
  /** Active 1-based page number (always 1 in "all" mode). */
  page: number;
  /** Active items-per-page setting (number or "all"). */
  perPage: number | "all";
  /** Updates ?page= in URL while preserving all other query params. */
  setPage: (next: number) => void;
  /** Updates ?per_page= in URL, resets to page 1, and saves preference in localStorage. */
  setPerPage: (next: number | "all") => void;
}

function parsePageParam(raw: string | null): number {
  if (raw === null) return 1;
  const trimmed = raw.trim();
  if (!/^[1-9]\d{0,6}$/.test(trimmed)) return 1;
  const n = Number(trimmed);
  return n >= 1 && n <= 1_000_000 ? n : 1;
}

/**
 * Synchronizes numbered / All-mode pagination with URL query parameters (?page=&per_page=)
 * and per-screen localStorage display preferences (specs/024 §1).
 *
 * Never writes to localStorage on mount; only persists when the user explicitly changes per_page.
 */
export function useListPagination(
  screen: PerPageScreen,
  defaultPerPage: PerPageChoice = 100,
): ListPaginationState {
  const [params, setParams] = useSearchParams();
  const urlPerPage = parsePerPageParam(params.get("per_page"), 1000, true);
  const storedPerPage = readPerPagePreference(screen);
  const perPage: number | "all" = urlPerPage ?? storedPerPage ?? defaultPerPage;
  const page = perPage === "all" ? 1 : parsePageParam(params.get("page"));

  const setPage = useCallback(
    (next: number) => {
      const clamped = Math.max(1, Math.floor(next));
      setParams(
        (previous) => {
          const updated = new URLSearchParams(previous);
          if (clamped <= 1) updated.delete("page");
          else updated.set("page", String(clamped));
          return updated;
        },
        { replace: true },
      );
    },
    [setParams],
  );

  const setPerPage = useCallback(
    (next: number | "all") => {
      const choice = parsePerPageChoice(String(next));
      if (choice !== undefined) {
        writePerPagePreference(screen, choice);
      }
      setParams(
        (previous) => {
          const updated = new URLSearchParams(previous);
          updated.set("per_page", String(next));
          updated.delete("page");
          return updated;
        },
        { replace: true },
      );
    },
    [screen, setParams],
  );

  return { page, perPage, setPage, setPerPage };
}

export interface PaginatedResult<T> {
  items: T[] | undefined;
  totalCount: number;
  page: number;
  perPage: number;
  totalPages: number;
  truncated: boolean;
  error: unknown;
  loading: boolean;
  reload: () => void;
  at: number;
}

/**
 * Fetches a single numbered or All-mode page using `useResource` (cancelling stale requests
 * automatically via AbortController whenever the key or reload turn changes).
 */
export function usePaginated<T>(
  key: string,
  load: (signal: AbortSignal) => Promise<Page<T>>,
  turn?: number,
): PaginatedResult<T> {
  const res = useResource(key, load, turn);
  const data = res.data;
  const items = data?.items;
  const totalCount = data?.total_count ?? items?.length ?? 0;
  const page = data?.page ?? 1;
  const perPage = data?.per_page ?? items?.length ?? 100;
  const totalPages =
    data?.total_pages ?? (totalCount === 0 ? 0 : perPage > 0 ? Math.ceil(totalCount / perPage) : 1);
  return {
    items,
    totalCount,
    page,
    perPage,
    totalPages,
    truncated: data?.truncated === true,
    error: res.error,
    loading: res.loading,
    reload: res.reload,
    at: res.at,
  };
}
