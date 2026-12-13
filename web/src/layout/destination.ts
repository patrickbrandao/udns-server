/**
 * Address to go to after a sign-in or a change of password, from the state that the router
 * keeps. Only a path of the interface: what starts with two slashes is the address of another
 * site for the browser, which takes a backslash as one too.
 */
export function destination(state: unknown): string {
  const from = (state as { from?: unknown } | null)?.from;
  return typeof from === "string" && /^\/(?![/\\])/.test(from) ? from : "/zones";
}
