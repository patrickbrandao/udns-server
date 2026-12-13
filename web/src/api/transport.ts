import { simulatedTransport } from "../mock/server";

/** Sends one request to the API. Same form as `fetch`. */
export type Transport = (path: string, init: RequestInit) => Promise<Response>;

/**
 * The only link between the screens and the simulated data, besides the notice that
 * `main.tsx` adds. Phase F2 replaces it with `fetch` and removes `src/mock/`, with no change
 * in the screens.
 */
export const transport: Transport = simulatedTransport;
