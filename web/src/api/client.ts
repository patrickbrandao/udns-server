import { transport } from "./transport";
import type {
  AccessEntry,
  Account,
  AuditEntry,
  Batch,
  Change,
  Debug,
  Denial,
  Dnssec,
  DnssecAction,
  NewToken,
  NewTsigKey,
  NewZone,
  Page,
  Permission,
  Problem,
  RestorePlan,
  RestoreTarget,
  Role,
  RRset,
  Server,
  Status,
  Token,
  TsigKey,
  User,
  Zone,
} from "./types";

/** An answer of the API other than success, or no answer at all (status 0). */
export class ApiError extends Error {
  readonly problem: Problem;

  constructor(problem: Problem) {
    super(problem.detail ?? problem.title);
    this.name = "ApiError";
    this.problem = problem;
  }

  get status(): number {
    return this.problem.status;
  }

  get code(): string {
    return this.problem.code;
  }
}

/** Text to show for any error. */
export function errorMessage(error: unknown): string {
  return error instanceof ApiError ? error.message : "An unexpected error stopped this request.";
}

/** Message of the first error of a 422 about the given field. */
export function fieldError(error: unknown, field: string): string | undefined {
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
}

async function readProblem(response: Response): Promise<Problem> {
  const fallback: Problem = {
    type: "about:blank",
    title: `The server answered with status ${String(response.status)}.`,
    status: response.status,
    code: "unknown",
  };
  if (!(response.headers.get("Content-Type") ?? "").startsWith("application/problem+json")) {
    return fallback;
  }
  try {
    return { ...fallback, ...((await response.json()) as Partial<Problem>) };
  } catch {
    return fallback;
  }
}

/**
 * Proof that a change comes from this interface (specs/010). A page of another site cannot
 * add a header of its own without a permission that the server never gives, so the API
 * refuses a change made with the session cookie and without it. It is not a secret.
 */
const forgeryHeader = { "X-UDNS-Request": "web" };

async function call<T>(method: string, path: string, options: Options = {}): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (method !== "GET") Object.assign(headers, forgeryHeader);
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  if (options.version !== undefined) headers["If-Match"] = `"${options.version}"`;
  let response: Response;
  try {
    response = await transport(`/api/v1${path}`, {
      method,
      headers,
      credentials: "same-origin",
      body: options.body === undefined ? null : JSON.stringify(options.body),
      signal: options.signal ?? null,
    });
  } catch (error) {
    if (options.signal?.aborted) throw error;
    throw new ApiError({
      type: "about:blank",
      title: "No answer",
      detail: "The server did not answer. Check your connection and try again.",
      status: 0,
      code: "no_answer",
    });
  }
  if (!response.ok) {
    const problem = await readProblem(response);
    if (problem.status === 401 && problem.code === "session_required") onUnauthorized?.();
    throw new ApiError(problem);
  }
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

const enc = encodeURIComponent;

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
  login: (username: string, password: string) =>
    call<Account>("POST", "/session", { body: { username, password } }),
  logout: () => call<undefined>("DELETE", "/session"),
  me: (signal?: AbortSignal) => call<Account>("GET", "/me", signal ? { signal } : {}),
  changePassword: (current: string, password: string) =>
    call<Account>("PUT", "/me/password", { body: { current, password } }),
  status: (signal: AbortSignal) => call<Status>("GET", "/status", { signal }),

  zones: (search: string, cursor: string | null, signal: AbortSignal) =>
    call<Page<Zone>>("GET", query("/zones", { search, cursor }), { signal }),
  /** Zones with query logging on. */
  zonesLogging: (cursor: string | null, signal: AbortSignal) =>
    call<Page<Zone>>("GET", query("/zones", { query_log: "true", cursor }), { signal }),
  zone: (zone: string, signal: AbortSignal) => call<Zone>("GET", `/zones/${enc(zone)}`, { signal }),
  createZone: (zone: NewZone) => call<Zone>("POST", "/zones", { body: zone }),
  deleteZone: (zone: Zone) =>
    call<undefined>("DELETE", `/zones/${enc(zone.name)}`, { version: zone.version }),

  rrsets: (zone: string, filter: RRsetFilter, cursor: string | null, signal: AbortSignal) =>
    call<Page<RRset>>(
      "GET",
      query(`/zones/${enc(zone)}/rrsets`, {
        name: filter.name,
        type: filter.type,
        active: filter.inactive ? "false" : undefined,
        cursor,
      }),
      { signal },
    ),
  saveBatch: (zone: string, changes: Change[]) =>
    call<Batch>("POST", `/zones/${enc(zone)}/batches`, { body: { changes } }),

  history: (zone: string, name: string, cursor: string | null, signal: AbortSignal) =>
    call<Page<Batch>>("GET", query(`/zones/${enc(zone)}/history`, { name, cursor }), { signal }),
  planRestore: (zone: string, target: RestoreTarget, signal: AbortSignal) =>
    call<RestorePlan>("POST", `/zones/${enc(zone)}/restore`, {
      body: { ...target, dry_run: true },
      signal,
    }),
  restore: (zone: string, target: RestoreTarget, version: string) =>
    call<Batch>("POST", `/zones/${enc(zone)}/restore`, { body: target, version }),

  dnssec: (zone: string, signal: AbortSignal) =>
    call<Dnssec>("GET", `/zones/${enc(zone)}/dnssec`, { signal }),
  dnssecAction: (
    zone: string,
    action: DnssecAction,
    version: string,
    body: { denial?: Denial; ds_ttl?: number } = {},
  ) => call<Dnssec>("POST", `/zones/${enc(zone)}/dnssec/${action}`, { body, version }),

  setZoneQueryLog: (zone: Zone, enabled: boolean, hours: number | null) =>
    call<Zone>("PUT", `/zones/${enc(zone.name)}/query-log`, {
      body: { enabled, hours },
      version: zone.version,
    }),

  tsigKeys: (zone: string, signal: AbortSignal) =>
    call<Page<TsigKey>>("GET", `/zones/${enc(zone)}/tsig-keys`, { signal }),
  createTsigKey: (zone: string, key: NewTsigKey) =>
    call<TsigKey & { secret: string }>("POST", `/zones/${enc(zone)}/tsig-keys`, { body: key }),
  deleteTsigKey: (zone: string, key: TsigKey) =>
    call<undefined>("DELETE", `/zones/${enc(zone)}/tsig-keys/${enc(key.id)}`, {
      version: key.version,
    }),

  tokens: (signal: AbortSignal) => call<Page<Token>>("GET", "/tokens", { signal }),
  createToken: (token: NewToken) =>
    call<Token & { token: string }>("POST", "/tokens", { body: token }),
  deleteToken: (token: Token) =>
    call<undefined>("DELETE", `/tokens/${enc(token.id)}`, { version: token.version }),

  users: (signal: AbortSignal) => call<Page<User>>("GET", "/users", { signal }),
  user: (username: string, signal: AbortSignal) =>
    call<User>("GET", `/users/${enc(username)}`, { signal }),
  createUser: (user: {
    username: string;
    email: string | null;
    administrator: boolean;
    password: string;
  }) => call<User>("POST", "/users", { body: user }),
  updateUser: (
    user: User,
    change: { email?: string | null; administrator?: boolean; active?: boolean; password?: string },
  ) => call<User>("PATCH", `/users/${enc(user.username)}`, { body: change, version: user.version }),
  deleteUser: (user: User) =>
    call<undefined>("DELETE", `/users/${enc(user.username)}`, { version: user.version }),
  permissions: (username: string, signal: AbortSignal) =>
    call<Page<Permission>>("GET", `/users/${enc(username)}/permissions`, { signal }),
  /** `current` is the permission being replaced, or null for a new one. */
  setPermission: (
    username: string,
    zone: string,
    role: Exclude<Role, "administrator">,
    current: Permission | null,
  ) =>
    call<Permission>("PUT", `/users/${enc(username)}/permissions/${enc(zone)}`, {
      body: { role },
      ...(current ? { version: current.version } : {}),
    }),
  deletePermission: (username: string, permission: Permission) =>
    call<undefined>("DELETE", `/users/${enc(username)}/permissions/${enc(permission.zone)}`, {
      version: permission.version,
    }),

  servers: (signal: AbortSignal) => call<Page<Server>>("GET", "/servers", { signal }),
  retireServer: (server: Server) =>
    call<undefined>("DELETE", `/servers/${enc(server.id)}`, { version: server.version }),

  setServerQueryLog: (hours: number | null) =>
    call<Status>("PUT", "/query-log", { body: { hours } }),
  setDebug: (hours: number | null) => call<Debug>("PUT", "/debug", { body: { hours } }),
  audit: (account: string, cursor: string | null, signal: AbortSignal) =>
    call<Page<AuditEntry>>("GET", query("/audit", { account, cursor }), { signal }),
  accessLog: (account: string, cursor: string | null, signal: AbortSignal) =>
    call<Page<AccessEntry>>("GET", query("/access-log", { account, cursor }), { signal }),
};
