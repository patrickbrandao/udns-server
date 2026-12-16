import type { ReactNode } from "react";
import { ApiError, errorMessage, isStale, mayBeDone } from "../api/client";
import { isProblem } from "../api/problem";
import type { Action } from "../hooks/useAction";
import type { Pages } from "../hooks/usePages";
import type { Resource } from "../hooks/useResource";
import { Data } from "./Data";
import { Button } from "./Button";
import { Notice } from "./Notice";
import { Time } from "./Timestamp";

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

/** Something that failed and changes nothing, as a sign-in. */
export function ActionError({ title, error }: { title: string; error: unknown }) {
  if (error === undefined) return null;
  return (
    <Notice tone="danger" alert title={title}>
      <p>
        <Data sentence value={errorMessage(error)} />
      </p>
    </Notice>
  );
}

interface ChangeErrorProps {
  /** What is said when it is known that the change was not made: "Could not create the zone". */
  title: string;
  change: Pick<Action<never>, "error" | "unsure">;
  /** The form already says why, beside the field. */
  known?: boolean;
  /** How to know what became of it, when nobody said, without losing what was typed. */
  advice: ReactNode;
  /** The same when a later attempt is refused, as because the first one was done. */
  found?: ReactNode;
  /** Reads again what the change is about. */
  onRead?: () => void;
  /** What is known besides the error. */
  children?: ReactNode;
}

/**
 * A change that did not work, or of which nothing is known: without an answer of the API it may
 * have been made. Nothing typed is lost: it stays on the form.
 */
export function ChangeError({
  title,
  change: { error, unsure },
  known = false,
  advice,
  found = advice,
  onRead,
  children,
}: ChangeErrorProps) {
  if (error === undefined) return null;
  const read = onRead && (
    <Button small onPress={onRead}>
      Read what is there now
    </Button>
  );
  if (mayBeDone(error)) {
    return (
      <Notice tone="danger" alert title="It may have been done">
        <p>
          <Data sentence value={errorMessage(error)} />
        </p>
        {children}
        <p>{advice}</p>
        {read}
      </Notice>
    );
  }
  return (
    <>
      {!known && (
        <Notice tone="danger" alert title={title}>
          <p>
            <Data sentence value={errorMessage(error)} />
          </p>
          {error instanceof ApiError &&
            isProblem(error.problem, "dnssec_waiting") &&
            (error.problem.available_at === null ? (
              <p>The waiting period has not started yet.</p>
            ) : error.problem.available_at !== undefined ? (
              <p>
                Available after <Time value={error.problem.available_at} />.
              </p>
            ) : null)}
          {children}
          {isStale(error) && !unsure && (
            <>
              <p>
                {onRead ? "This page shows it as it was. Read it before you try again." : found}
              </p>
              {read}
            </>
          )}
        </Notice>
      )}
      {unsure && (
        <Notice tone="warning" alert title="An earlier attempt may have been done">
          <p>Nobody said what became of it, and that may be why this one was refused.</p>
          <p>{found}</p>
          {read}
        </Notice>
      )}
    </>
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
