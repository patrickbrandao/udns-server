/** Sends one request to the API. Same form as `fetch`. */
export type Transport = (path: string, init: RequestInit) => Promise<Response>;

const toServer: Transport = (path, init) => fetch(path, init);
let send = toServer;

/**
 * The only way to the API. It is the server that the page came from, unless `setTransport` put the
 * simulated data of `src/mock/` in its place, which only `src/simulated.tsx` and the tests do: it
 * is not part of what the server delivers.
 */
export const transport: Transport = (path, init) => send(path, init);

export function setTransport(other: Transport = toServer): void {
  send = other;
}
