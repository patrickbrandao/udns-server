import { simulatedTransport } from "../mock/server";

/** Sends one request to the API. Same form as `fetch`. */
export type Transport = (path: string, init: RequestInit) => Promise<Response>;

/**
 * The only link between the screens and the simulated data. Phase F2 replaces it with
 * `fetch` and removes `src/mock/`, with no change in the screens.
 */
export const transport: Transport = simulatedTransport;

/** True while any answer is simulated: every screen then shows a permanent notice. */
export const simulated = transport === simulatedTransport;
