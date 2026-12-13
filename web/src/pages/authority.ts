import { contactError } from "../dns/mailbox";
import { nameError } from "../dns/names";

/** Name with the final dot: in this field every name is a full one. */
function fullName(text: string): string {
  const name = text.trim().toLowerCase();
  return name.endsWith(".") ? name : `${name}.`;
}

/** Names typed one per line, or separated by spaces or commas. */
export function splitNames(text: string): string[] {
  return text
    .split(/[\s,]+/)
    .filter((n) => n !== "")
    .map(fullName);
}

/** Problems of the name servers and of the contact of a new zone, by field. */
export function checkAuthority(nameservers: string, contact: string): Record<string, string> {
  const problems: Record<string, string> = {};
  const names = splitNames(nameservers);
  if (names.length === 0) problems.nameservers = "Enter at least one name server.";
  for (const name of names) {
    const problem = nameError(name);
    if (problem !== undefined) problems.nameservers = problem;
  }
  const bad = contact.trim() === "" ? "Enter a contact." : contactError(contact);
  if (bad !== undefined) problems.contact = bad;
  return problems;
}
