import { Notice } from "../ui/Notice";

/** What was typed in a page that closed because the account cannot open it anymore. */
export function LostNotice({ what }: { what: string[] }) {
  if (what.length === 0) return null;
  return (
    <Notice tone="warning" alert title="What you typed was not saved">
      <p>Your account does not have access to this page anymore. This was lost:</p>
      <ul className="lost">
        {what.map((each) => (
          <li key={each}>{each}</li>
        ))}
      </ul>
    </Notice>
  );
}
