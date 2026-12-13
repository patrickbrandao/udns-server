/** Pages about the session itself: after a sign-in they would end it, or ask for it again. */
const session = new Set(["login", "sign-out"]);

/**
 * Address to go to after a sign-in or a change of password, from the state that the router
 * keeps. Only a path of the interface: what starts with two slashes is the address of another
 * site for the browser, which takes a backslash as one too, and drops a tab or a new line
 * between them. `here` is the page that is left, which is not where to go either.
 */
export function destination(state: unknown, here?: string): string {
  const from = (state as { from?: unknown } | null)?.from;
  const start = "/zones";
  if (typeof from !== "string" || !/^\/(?![/\\])\P{Cc}*$/u.test(from)) return start;
  let path: string;
  try {
    // The router takes the same page in other letter case, with escapes, dots or a slash at the end.
    path = decodeURIComponent(new URL(from, "https://interface.invalid").pathname).toLowerCase();
  } catch {
    return start;
  }
  const page = path.replace(/^\/|\/+$/g, "");
  return page.startsWith("/") || session.has(page) || page === here ? start : from;
}
