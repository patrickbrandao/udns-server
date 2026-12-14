import { useCallback, useState } from "react";
import type { Page } from "../api/types";
import { useResource } from "./useResource";

export interface Pages<T> {
  items: T[] | undefined;
  error: unknown;
  loading: boolean;
  hasMore: boolean;
  loadingMore: boolean;
  moreError: unknown;
  loadMore: () => void;
  reload: () => void;
  /** The moment in which the reading of the list began: see `moment`. */
  at: number;
}

interface Extra<T> {
  /** First page these items continue. */
  first: Page<T>;
  items: T[];
  cursor: string | null;
  error: unknown;
  loading: boolean;
}

/** A list read page by page. Reading it again goes back to the first page. See `useResource`. */
export function usePages<T>(
  key: string,
  load: (cursor: string | null, signal: AbortSignal) => Promise<Page<T>>,
  turn?: number,
): Pages<T> {
  const first = useResource(key, (signal) => load(null, signal), turn);
  const [extra, setExtra] = useState<Extra<T>>();
  const page = first.data;
  const more = extra?.first === page ? extra : undefined;
  const cursor = more ? more.cursor : (page?.next_cursor ?? null);

  const loadMore = useCallback(() => {
    if (page === undefined || cursor === null || more?.loading) return;
    const base: Extra<T> = {
      first: page,
      items: more?.items ?? [],
      cursor,
      error: undefined,
      loading: true,
    };
    setExtra(base);
    const settle = (result: Partial<Extra<T>>) => {
      // Ignored when the list was read again in the meantime.
      setExtra((now) => (now === base ? { ...base, loading: false, ...result } : now));
    };
    load(cursor, new AbortController().signal).then(
      (next) => {
        settle({ items: [...base.items, ...next.items], cursor: next.next_cursor });
      },
      (error: unknown) => {
        settle({ error });
      },
    );
  }, [page, cursor, more, load]);

  return {
    items: page === undefined ? undefined : [...page.items, ...(more?.items ?? [])],
    error: first.error,
    loading: first.loading,
    hasMore: cursor !== null,
    loadingMore: more?.loading ?? false,
    moreError: more?.error,
    loadMore,
    reload: first.reload,
    at: first.at,
  };
}
