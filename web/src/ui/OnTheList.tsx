import { errorMessage } from "../api/client";
import type { Pages } from "../hooks/usePages";
import { raw, type Untrusted } from "../untrusted";
import { Data } from "./Data";
import { Time } from "./Timestamp";

interface OnTheListProps {
  /** "token" or "key". */
  what: string;
  /** The name that was sent. */
  name: string;
  /** The list, which is read again when the answer is lost. */
  pages: Pages<{ name: Untrusted; created_at: string }>;
}

/**
 * Whether what may have been created is there. The form says it: on a phone it covers the list,
 * and closing it would lose what was typed.
 */
export function OnTheList({
  what,
  name,
  pages: { items, error, loading, hasMore },
}: OnTheListProps) {
  if (loading) return <>Reading the list again…</>;
  if (error !== undefined || items === undefined) {
    return (
      <>
        The list could not be read again: <Data sentence value={errorMessage(error)} />
      </>
    );
  }
  const found = items.find((item) => raw(item.name) === raw(name));
  return found === undefined ? (
    <>
      {hasMore
        ? `The first ${String(items.length)} of the list, read again,`
        : "The list, read again,"}{" "}
      {hasMore ? "have" : "has"} no {what} <Data value={name} />.
    </>
  ) : (
    <>
      The list has the {what} <Data value={found.name} />, created on{" "}
      <Time value={found.created_at} />.
    </>
  );
}
