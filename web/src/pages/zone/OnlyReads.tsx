import { Notice } from "../../ui/Notice";

/**
 * Beside what was typed by somebody who could change the zone and cannot anymore. It stays, for who
 * wants to copy it, without what would send it.
 */
export function OnlyReads({ what }: { what: string }) {
  return (
    <Notice tone="warning" alert title="You can only read this zone now">
      <p>Your role in it changed, so {what} cannot be saved. You can still copy what is here.</p>
    </Notice>
  );
}
