import { addressPart, joined, plain, untrusted, type AnyText, type Untrusted } from "../untrusted";
import { isProblem, nothingDone, readProblem, readRetry } from "./problem";
import * as shapes from "./shapes";
import { transport } from "./transport";
import type {
  Change,
  Denial,
  DnssecAction,
  NewToken,
  NewTsigKey,
  NewZone,
  Permission,
  Problem,
  RestoreTarget,
  Role,
  Sent,
  Server,
  Token,
  TsigKey,
  User,
  Zone,
} from "./types";

interface ErrorFacts {
  retry?: string | undefined;
  uncertain?: boolean;
  /** What is known of the change, when it is not what the problem says. */
  result?: string | undefined;
}

/** An answer of the API other than success, or no answer at all (status 0). */
export class ApiError extends Error {
  readonly problem: Problem;
  /** When the server says that the same request may work, in words. */
  readonly retry: string | undefined;
  /** Nobody who knows said whether the change that was asked was made. */
  readonly uncertain: boolean;
  /** What to say of that, besides the problem. */
  readonly result: string | undefined;

  constructor(problem: Problem, { retry, uncertain = false, result }: ErrorFacts = {}) {
    super(plain(problem.detail ?? problem.title));
    this.name = "ApiError";
    this.problem = problem;
    this.retry = retry;
    this.uncertain = uncertain;
    this.result = result;
  }

  get status(): number {
    return this.problem.status;
  }

  get code(): string {
    return this.problem.code;
  }
}

/**
 * Whether the change that ended with this error may be done: the page must not say that it is not.
 * Only a problem of the API, or a request that never left, says that. An error of this program
 * says nothing: it may have come after the answer.
 */
export function mayBeDone(error: unknown): boolean {
  return !(error instanceof ApiError) || error.uncertain;
}

/** Text to show for any error. */
export function errorMessage(error: unknown): Untrusted {
  if (!(error instanceof ApiError)) return untrusted("An unexpected error stopped this request.");
  const { problem, result, retry } = error;
  return [result, retry].reduce<Untrusted>(
    (text, more) => (more === undefined ? text : joined`${text} ${more}`),
    problem.detail ?? problem.title,
  );
}

/** Message of the first error of a 422 about the given field. */
export function fieldError(error: unknown, field: string): Untrusted | undefined {
  if (!(error instanceof ApiError)) return undefined;
  return error.problem.errors?.find((e) => e.field === field)?.detail;
}

type UnauthorizedListener = () => void;
let onUnauthorized: UnauthorizedListener | undefined;

/** Registers what to do when the API answers that the session is no longer valid. */
export function setUnauthorizedListener(listener: UnauthorizedListener | undefined): void {
  onUnauthorized = listener;
}

interface Options {
  body?: unknown;
  /** Version read before the change, sent in If-Match. */
  version?: string;
  signal?: AbortSignal;
  /** A request that is not a GET and changes nothing of the zones or accounts. */
  harmless?: boolean;
  /** What the answer brings only once, as the secret of a new key. */
  secret?: "token" | "key" | undefined;
}

/** What is asked, when it changes something; undefined when it only reads. */
type Asked = Pick<Options, "secret"> | undefined;

/** An error that the API did not describe. */
function ownError(
  status: number,
  code: string,
  title: string,
  detail: string,
  facts: ErrorFacts = {},
): ApiError {
  return new ApiError(
    { type: "about:blank", title: untrusted(title), detail: untrusted(detail), status, code },
    facts,
  );
}

/** What is known of a change that nobody answered for, and of the secret that it was to bring. */
function unknownResult(secret: Options["secret"]): string {
  const lost = `If it was done, the secret of the ${secret ?? ""} is lost: it is sent only once. Remove the ${secret ?? ""} if it is on the list, and create another one.`;
  return `What you asked may have been done, or not.${secret === undefined ? "" : ` ${lost}`}`;
}

/**
 * Something on the way, such as a proxy, answered with a page of its own, or cut or changed the
 * answer. Whatever its status, also one of success, it does not say what became of a change.
 */
function foreignAnswer({ status, headers }: Response, change: Asked): ApiError {
  const who = `What answered is not the API of this server, or its answer is incomplete (HTTP status ${String(status)}).`;
  return ownError(
    status,
    "foreign_answer",
    "Unreadable answer",
    change === undefined
      ? `${who} If there is a proxy on the way, check it, and try again.`
      : `${who} ${unknownResult(change.secret)}`,
    { retry: readRetry(headers), uncertain: change !== undefined },
  );
}

/**
 * Whether the browser has no network at all. Only then is it sure that a request did not leave:
 * every other failure, also in the middle of an answer, looks the same from here. The address of
 * this same machine needs no network.
 */
function isOffline(): boolean {
  return (
    !navigator.onLine &&
    !/^(localhost|.+\.localhost|127(\.\d+){3}|\[::1\])$/.test(window.location.hostname)
  );
}

/**
 * Who answered wants the request sent to another address. The API never asks for that: it is a
 * proxy, as one with a sign-in page of its own. The request does not follow: most redirections turn
 * a change into a GET, whose answer may look like the one of a change that was made.
 */
function redirected(change: Asked): ApiError {
  const who =
    "What answered is not the API of this server: it sent this request to another address.";
  return ownError(
    0,
    "redirected",
    "Sent to another address",
    change === undefined
      ? `${who} If there is a proxy on the way, check it, and try again.`
      : `${who} ${unknownResult(change.secret)}`,
    { uncertain: change !== undefined },
  );
}

/** Nothing answered. */
function noAnswer(change: Asked, left: boolean): ApiError {
  if (!left) {
    return ownError(
      0,
      "not_sent",
      "Not sent",
      "Your browser has no connection, so this was not sent. Try again when it has one.",
    );
  }
  return ownError(
    0,
    "no_answer",
    "No answer",
    change === undefined
      ? "The server did not answer. Check your connection and try again."
      : `The server did not answer. ${unknownResult(change.secret)}`,
    { uncertain: change !== undefined },
  );
}

/**
 * Proof that a change comes from this interface (specs/010). A page of another site cannot
 * add a header of its own without a permission that the server never gives, so the API
 * refuses a change made with the session cookie and without it. It is not a secret.
 */
const forgeryHeader = { "X-UDNS-Request": "web" };

/** What is sent. Making it fails before anything leaves. */
function prepare(method: string, { body, version, signal }: Options): RequestInit {
  try {
    const headers = new Headers({ Accept: "application/json" });
    if (method !== "GET") {
      for (const [name, value] of Object.entries(forgeryHeader)) headers.set(name, value);
    }
    if (body !== undefined) headers.set("Content-Type", "application/json");
    // A version that no header can have, from a server that is not well, is refused here.
    if (version !== undefined) headers.set("If-Match", `"${version}"`);
    return {
      method,
      headers,
      credentials: "same-origin",
      // Not followed: the answer says only that there was one.
      redirect: "manual",
      body: body === undefined ? null : JSON.stringify(body),
      signal: signal ?? null,
    };
  } catch {
    throw ownError(
      0,
      "not_sent",
      "Not sent",
      "This request could not be made, so it was not sent.",
    );
  }
}

/** Sends a request. An answer that is a success but does not pass the check is an error too. */
async function call<T>(
  check: shapes.Check<T>,
  method: string,
  path: string,
  options: Options = {},
): Promise<T> {
  const { signal } = options;
  const change: Asked =
    method === "GET" || options.harmless === true ? undefined : { secret: options.secret };
  const request = prepare(method, options);
  const offline = isOffline();
  let response: Response;
  try {
    response = await transport(`/api/v1${path}`, request);
  } catch (error) {
    if (signal?.aborted) throw error;
    throw noAnswer(change, !(offline && isOffline()));
  }
  if (response.type === "opaqueredirect" || response.redirected) throw redirected(change);
  let body: unknown;
  if (response.status !== 204) {
    try {
      body = await response.json();
    } catch (error) {
      if (signal?.aborted) throw error;
      throw foreignAnswer(response, change);
    }
  }
  if (response.ok) {
    if (check(body)) return body;
    throw foreignAnswer(response, change);
  }
  const problem = readProblem(body, response.status);
  if (problem === undefined) throw foreignAnswer(response, change);
  // Others describe their errors in this way too. Only the API has these codes, each with its status,
  // and only the contract says which of them mean that nothing was done.
  if (isProblem(problem, "authentication_required")) onUnauthorized?.();
  const uncertain = change !== undefined && !nothingDone(problem);
  throw new ApiError(problem, {
    retry: readRetry(response.headers),
    uncertain,
    result: uncertain ? unknownResult(change.secret) : undefined,
  });
}

/** Adds the parameters that have a value to a path. */
function query(path: string, params: Record<string, string | null | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== null && value !== undefined && value !== "") search.set(key, value);
  }
  const text = search.toString();
  return text === "" ? path : `${path}?${text}`;
}

export interface RRsetFilter {
  name?: string;
  type?: string;
  /** Only the sets kept inactive. */
  inactive?: boolean;
}

/** Every operation of the interface, by route of specs/009. */
export const api = {
  login: (username: Sent, password: string) =>
    call(shapes.isAccount, "POST", "/session", { body: { username, password }, harmless: true }),
  logout: () => call(shapes.isNothing, "DELETE", "/session", { harmless: true }),
  me: (signal?: AbortSignal) => call(shapes.isAccount, "GET", "/me", signal ? { signal } : {}),
  changePassword: (current: string, password: string) =>
    call(shapes.isAccount, "PUT", "/me/password", { body: { current, password } }),
  status: (signal: AbortSignal) => call(shapes.isStatus, "GET", "/status", { signal }),

  zones: (search: string, cursor: string | null, signal: AbortSignal) =>
    call(shapes.isZones, "GET", query("/zones", { search, cursor }), { signal }),
  /** Zones with query logging on. */
  zonesLogging: (cursor: string | null, signal: AbortSignal) =>
    call(shapes.isZones, "GET", query("/zones", { query_log: "true", cursor }), { signal }),
  zone: (zone: AnyText, signal: AbortSignal) =>
    call(shapes.isZone, "GET", `/zones/${addressPart(zone)}`, { signal }),
  createZone: (zone: NewZone) => call(shapes.isZone, "POST", "/zones", { body: zone }),
  deleteZone: (zone: Zone) =>
    call(shapes.isNothing, "DELETE", `/zones/${addressPart(zone.name)}`, { version: zone.version }),

  rrsets: (zone: AnyText, filter: RRsetFilter, cursor: string | null, signal: AbortSignal) =>
    call(
      shapes.isRRsets,
      "GET",
      query(`/zones/${addressPart(zone)}/rrsets`, {
        name: filter.name,
        type: filter.type,
        active: filter.inactive ? "false" : undefined,
        cursor,
      }),
      { signal },
    ),
  saveBatch: (zone: AnyText, changes: Change[]) =>
    call(shapes.isBatch, "POST", `/zones/${addressPart(zone)}/batches`, { body: { changes } }),

  history: (zone: AnyText, name: string, cursor: string | null, signal: AbortSignal) =>
    call(shapes.isBatches, "GET", query(`/zones/${addressPart(zone)}/history`, { name, cursor }), {
      signal,
    }),
  planRestore: (zone: AnyText, target: RestoreTarget, signal: AbortSignal) =>
    call(shapes.isRestorePlan, "POST", `/zones/${addressPart(zone)}/restore`, {
      body: { ...target, dry_run: true },
      signal,
      harmless: true,
    }),
  restore: (zone: AnyText, target: RestoreTarget, version: string) =>
    call(shapes.isBatch, "POST", `/zones/${addressPart(zone)}/restore`, { body: target, version }),

  dnssec: (zone: AnyText, signal: AbortSignal) =>
    call(shapes.isDnssec, "GET", `/zones/${addressPart(zone)}/dnssec`, { signal }),
  dnssecAction: (
    zone: AnyText,
    action: DnssecAction,
    version: string,
    body: { denial?: Denial; ds_ttl?: number } = {},
  ) =>
    call(shapes.isDnssec, "POST", `/zones/${addressPart(zone)}/dnssec/${action}`, {
      body,
      version,
    }),

  setZoneQueryLog: (zone: Zone, enabled: boolean, hours: number | null) =>
    call(shapes.isZone, "PUT", `/zones/${addressPart(zone.name)}/query-log`, {
      body: { enabled, hours },
      version: zone.version,
    }),

  tsigKeys: (zone: AnyText, signal: AbortSignal) =>
    call(shapes.isTsigKeys, "GET", `/zones/${addressPart(zone)}/tsig-keys`, { signal }),
  createTsigKey: (zone: AnyText, key: NewTsigKey) =>
    call(shapes.isCreatedTsigKey, "POST", `/zones/${addressPart(zone)}/tsig-keys`, {
      body: key,
      secret: "key",
    }),
  deleteTsigKey: (zone: AnyText, key: TsigKey) =>
    call(
      shapes.isNothing,
      "DELETE",
      `/zones/${addressPart(zone)}/tsig-keys/${addressPart(key.id)}`,
      {
        version: key.version,
      },
    ),

  tokens: (signal: AbortSignal) => call(shapes.isTokens, "GET", "/tokens", { signal }),
  createToken: (token: NewToken) =>
    call(shapes.isCreatedToken, "POST", "/tokens", { body: token, secret: "token" }),
  deleteToken: (token: Token) =>
    call(shapes.isNothing, "DELETE", `/tokens/${addressPart(token.id)}`, {
      version: token.version,
    }),

  users: (signal: AbortSignal) => call(shapes.isUsers, "GET", "/users", { signal }),
  user: (username: AnyText, signal: AbortSignal) =>
    call(shapes.isUser, "GET", `/users/${addressPart(username)}`, { signal }),
  createUser: (user: {
    username: string;
    email: string | null;
    administrator: boolean;
    password: string;
  }) => call(shapes.isUser, "POST", "/users", { body: user }),
  updateUser: (
    user: User,
    change: { email?: string | null; administrator?: boolean; active?: boolean; password?: string },
  ) =>
    call(shapes.isUser, "PATCH", `/users/${addressPart(user.username)}`, {
      body: change,
      version: user.version,
    }),
  deleteUser: (user: User) =>
    call(shapes.isNothing, "DELETE", `/users/${addressPart(user.username)}`, {
      version: user.version,
    }),
  permissions: (username: AnyText, signal: AbortSignal) =>
    call(shapes.isPermissions, "GET", `/users/${addressPart(username)}/permissions`, { signal }),
  /** `current` is the permission being replaced, or null for a new one. */
  setPermission: (
    username: AnyText,
    zone: AnyText,
    role: Exclude<Role, "administrator">,
    current: Permission | null,
  ) =>
    call(
      shapes.isPermission,
      "PUT",
      `/users/${addressPart(username)}/permissions/${addressPart(zone)}`,
      {
        body: { role },
        ...(current ? { version: current.version } : {}),
      },
    ),
  deletePermission: (username: AnyText, permission: Permission) =>
    call(
      shapes.isNothing,
      "DELETE",
      `/users/${addressPart(username)}/permissions/${addressPart(permission.zone)}`,
      {
        version: permission.version,
      },
    ),

  servers: (signal: AbortSignal) => call(shapes.isServers, "GET", "/servers", { signal }),
  retireServer: (server: Server) =>
    call(shapes.isNothing, "DELETE", `/servers/${addressPart(server.id)}`, {
      version: server.version,
    }),

  setServerQueryLog: (hours: number | null) =>
    call(shapes.isStatus, "PUT", "/query-log", { body: { hours } }),
  setDebug: (hours: number | null) => call(shapes.isDebug, "PUT", "/debug", { body: { hours } }),
  audit: (account: string, cursor: string | null, signal: AbortSignal) =>
    call(shapes.isAudit, "GET", query("/audit", { account, cursor }), { signal }),
  accessLog: (account: string, cursor: string | null, signal: AbortSignal) =>
    call(shapes.isAccessLog, "GET", query("/access-log", { account, cursor }), { signal }),
};
