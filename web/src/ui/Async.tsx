import type { ReactNode } from "react";
import { errorMessage, mayBeDone } from "../api/client";
import type { Pages } from "../hooks/usePages";
import type { Resource } from "../hooks/useResource";
import { Data } from "./Data";
import { Button } from "./Button";
import { Notice } from "./Notice";

export function Loading({ what }: { what: string }) {
  return (
    <div className="loading" role="status">
      <span className="spinner" aria-hidden="true" />
      Loading {what}…
    </div>
  );
}

export function LoadError({
  what,
  error,
  onRetry,
}: {
  what: string;
  error: unknown;
  onRetry: () => void;
}) {
  return (
    <Notice tone="danger" alert title={`Could not load ${what}`}>
      <p>
        <Data sentence value={errorMessage(error)} />
      </p>
      <Button small onPress={onRetry}>
        Try again
      </Button>
    </Notice>
  );
}

/** The result of an action that failed. Nothing typed is lost: it stays on the form. */
export function ActionError({ title, error }: { title: string; error: unknown }) {
  if (error === undefined) return null;
  return (
    <Notice tone="danger" alert title={mayBeDone(error) ? "It may have been done" : title}>
      <p>
        <Data sentence value={errorMessage(error)} />
      </p>
    </Notice>
  );
}

interface ResourceViewProps<T> {
  what: string;
  resource: Resource<T>;
  children: (data: T) => ReactNode;
}

/** Progress, error with a new attempt, or the data. */
export function ResourceView<T>({ what, resource, children }: ResourceViewProps<T>) {
  const { data, error, loading, reload } = resource;
  return (
    <>
      {error !== undefined && !loading && <LoadError what={what} error={error} onRetry={reload} />}
      {data === undefined ? loading && <Loading what={what} /> : children(data)}
    </>
  );
}

interface PagesViewProps<T> {
  what: string;
  pages: Pages<T>;
  empty: ReactNode;
  children: (items: T[]) => ReactNode;
}

/** The same for a list, with the empty state and the next pages. */
export function PagesView<T>({ what, pages, empty, children }: PagesViewProps<T>) {
  const { items, error, loading, reload } = pages;
  return (
    <>
      {error !== undefined && !loading && <LoadError what={what} error={error} onRetry={reload} />}
      {items === undefined && loading && <Loading what={what} />}
      {items?.length === 0 && <div className="empty">{empty}</div>}
      {items !== undefined && items.length > 0 && (
        <>
          {children(items)}
          <div className="more">
            <span role="status">
              {pages.hasMore
                ? `First ${String(items.length)} shown.`
                : `${String(items.length)} in total.`}
            </span>
            {pages.hasMore && (
              <Button small isPending={pages.loadingMore} onPress={pages.loadMore}>
                {pages.loadingMore ? "Loading more…" : "Load more"}
              </Button>
            )}
          </div>
          <ActionError title={`Could not load more ${what}`} error={pages.moreError} />
        </>
      )}
    </>
  );
}
