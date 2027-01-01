import {
  addressPart,
  joined,
  plain,
  untrusted,
  type AnyText,
  type Raw,
  type Untrusted,
} from "../untrusted";
import { isProblem, nothingDone, readProblem, readRetry } from "./problem";
import * as shapes from "./shapes";
import { transport } from "./transport";
import type {
  Change,
  CloneZoneInput,
  ConfigureZoneCertRequest,
  CreateManagedKeyRequest,
  CreateRecordCertRequest,
  Credentials,
  DnssecAction,
  DnssecKeyExportRequest,
  DnssecKeyImportRequest,
  DnssecOptions,
  GeneratePreviewRequest,
  GenerateRule,
  GenerateRuleInput,
  GroupAttachRequest,
  GroupBatchRequest,
  GroupChange,
  GroupDetachRequest,
  GroupPermission,
  GroupPermissionInput,
  GroupRole,
  GroupRRsetPutRequest,
  ImportZoneInput,
  ManagedKey,
  ManagedKeyCsrRequest,
  ManagedKeyExportRequest,
  MasterKeyRotateRequest,
  NewBatch,
  NewCatalogMember,
  NewTenant,
  NewToken,
  NewTsigKey,
  NewUser,
  NewView,
  NewZones,
  PasswordChange,
  Permission,
  PermissionInput,
  PqcKeyFormat,
  Problem,
  ReauthenticateRequest,
  RecordGroup,
  RecordGroupCreateRequest,
  RecordGroupUpdateRequest,
  RestoreTarget,
  RevokeZoneCertRequest,
  RollZoneAcmeAccountKeyRequest,
  RotateManagedKeyRequest,
  RRsetInput,
  SearchMatchMode,
  SearchScope,
  SearchSource,
  Sent,
  Server,
  ServerSwitch,
  ServerSwitchChange,
  Tenant,
  TenantMember,
  TenantMemberInput,
  TenantRole,
  TenantUpdate,
  TlsCertificateInstallRequest,
  TlsCsrRequest,
  TlsKeyExportRequest,
  Token,
  TsigKey,
  TsigKeyExportRequest,
  TsigKeyRotateRequest,
  TsigKeyUpdateRequest,
  UpdateManagedKeyRequest,
  UploadZoneCertRequest,
  User,
  UserChange,
  View,
  ViewUpdate,
  Zone,
  ZoneCertificate,
  ZoneCertStatus,
  ZoneEcsChange,
  ZoneOptionsChange,
  ZoneRole,
  ZoneSwitchChange,
  ZoneTransferChange,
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

/** Whether the change was refused because what it is about is not as it was read, or is gone. */
export function isStale(error: unknown): boolean {
  return (
    error instanceof ApiError &&
    (isProblem(error.problem, "version_conflict") || isProblem(error.problem, "not_found"))
  );
}

/** The account as it is now, when a change of it was refused because it is not as it was read. */
export function currentUser(error: unknown): User | undefined {
  if (!(error instanceof ApiError) || !isProblem(error.problem, "version_conflict")) {
    return undefined;
  }
  const { current } = error.problem;
  return shapes.isUser(current) ? current : undefined;
}

/** The view as it is now, when a change of it was refused because it is not as it was read. */
export function currentView(error: unknown): View | undefined {
  if (!(error instanceof ApiError) || !isProblem(error.problem, "version_conflict")) {
    return undefined;
  }
  const { current } = error.problem;
  return shapes.isView(current) ? current : undefined;
}

/** The zone as it is now, when a change of it was refused because it is not as it was read. */
export function currentZone(error: unknown): Zone | undefined {
  if (!(error instanceof ApiError) || !isProblem(error.problem, "version_conflict")) {
    return undefined;
  }
  const { current } = error.problem;
  return shapes.isZone(current) ? current : undefined;
}

/** The record group as it is now, when a change of it was refused because it is not as it was read. */
export function currentRecordGroup(error: unknown): RecordGroup | undefined {
  if (!(error instanceof ApiError) || !isProblem(error.problem, "version_conflict")) {
    return undefined;
  }
  const { current } = error.problem;
  return shapes.isRecordGroup(current) ? current : undefined;
}

/** The tenant as it is now, when a change of it was refused because it is not as it was read. */
export function currentTenant(error: unknown): Tenant | undefined {
  if (!(error instanceof ApiError) || !isProblem(error.problem, "version_conflict")) {
    return undefined;
  }
  const { current } = error.problem;
  return shapes.isTenant(current) ? current : undefined;
}

/** The tenant membership as it is now, when a change of it was refused because it is not as it was read. */
export function currentTenantMember(error: unknown): TenantMember | undefined {
  if (!(error instanceof ApiError) || !isProblem(error.problem, "version_conflict")) {
    return undefined;
  }
  const { current } = error.problem;
  return shapes.isTenantMember(current) ? current : undefined;
}

/** The zone permission as it is now, when a change of it was refused because it is not as it was read. */
export function currentPermission(error: unknown): Permission | undefined {
  if (!(error instanceof ApiError) || !isProblem(error.problem, "version_conflict")) {
    return undefined;
  }
  const { current } = error.problem;
  return shapes.isPermission(current) ? current : undefined;
}

/** The record group permission as it is now, when a change of it was refused because it is not as it was read. */
export function currentGroupPermission(error: unknown): GroupPermission | undefined {
  if (!(error instanceof ApiError) || !isProblem(error.problem, "version_conflict")) {
    return undefined;
  }
  const { current } = error.problem;
  return shapes.isGroupPermission(current) ? current : undefined;
}

/** The TSIG key as it is now, when a change of it was refused because it is not as it was read. */
export function currentTsigKey(error: unknown): TsigKey | undefined {
  if (!(error instanceof ApiError) || !isProblem(error.problem, "version_conflict")) {
    return undefined;
  }
  const { current } = error.problem;
  return shapes.isTsigKey(current) ? current : undefined;
}

/** The $GENERATE rule as it is now, when a change of it was refused because it is not as it was read. */
export function currentGenerateRule(error: unknown): GenerateRule | undefined {
  if (!(error instanceof ApiError) || !isProblem(error.problem, "version_conflict")) {
    return undefined;
  }
  const { current } = error.problem;
  return shapes.isGenerateRule(current) ? current : undefined;
}

/** The zone certificate as it is now, when a change of it was refused because it is not as it was read. */
export function currentZoneCertificate(error: unknown): ZoneCertificate | undefined {
  if (!(error instanceof ApiError) || !isProblem(error.problem, "version_conflict")) {
    return undefined;
  }
  const { current } = error.problem;
  return shapes.isZoneCertificate(current) ? current : undefined;
}

/** The managed key as it is now, when a change of it was refused because it is not as it was read. */
export function currentManagedKey(error: unknown): ManagedKey | undefined {
  if (!(error instanceof ApiError) || !isProblem(error.problem, "version_conflict")) {
    return undefined;
  }
  const { current } = error.problem;
  return shapes.isManagedKey(current) ? current : undefined;
}

/** Message of the first error of a 422 about the given field. */
export function fieldError(error: unknown, field: string): Untrusted | undefined {
  if (!(error instanceof ApiError)) return undefined;
  return error.problem.errors?.find((e) => e.field === field)?.detail;
}

interface SessionListener {
  /** The session is no longer valid. */
  ended: () => void;
  /** The account may not do what was asked: its role may not be the one that is known here. */
  forbidden: () => void;
}
let session: SessionListener | undefined;
/** How many times somebody signed in here: what an answer says is of the session of its request. */
let signIns = 0;
/** Account shown on this page: sent in X-UDNS-Account so the server refuses another tab's session. */
let expectedAccount: AnyText | Raw | undefined;

/** Registers what to do when an answer of the API says something about the session. */
export function setSessionListener(listener: SessionListener | undefined): void {
  session = listener;
}

/** Sets the account that requests with a session expect the cookie to belong to. */
export function setExpectedAccount(username: AnyText | Raw | undefined): void {
  expectedAccount = username;
}

interface Options {
  body?: unknown;
  /** Version read before the change, sent in If-Match, or null for what must not exist yet. */
  version?: string | null;
  signal?: AbortSignal;
  /** Request timeout in milliseconds (default 60_000). */
  timeoutMs?: number;
  /** A request that is not a GET and changes nothing of the zones or accounts. */
  harmless?: boolean;
  /** Whether the route uses a session (default true). False for signing in and out. */
  session?: boolean;
  /** What the answer brings only once, as the secret of a new key. */
  secret?: "token" | "key" | undefined;
  /** Additional request headers (e.g. X-UDNS-Export-Passphrase). */
  headers?: Record<string, string> | undefined;
}

const defaultTimeoutMs = 60_000;

interface TimeoutGuard {
  signal: AbortSignal;
  timedOut: () => boolean;
  race: <T>(promise: Promise<T>) => Promise<T>;
  cleanup: () => void;
}

/** Combines an optional caller AbortSignal with a bounded timeout, always clearing timers. */
function withTimeout(callerSignal: AbortSignal | undefined, timeoutMs: number): TimeoutGuard {
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);
  const onCallerAbort = () => {
    clearTimeout(timer);
    controller.abort();
  };
  if (callerSignal !== undefined) {
    if (callerSignal.aborted) {
      clearTimeout(timer);
      controller.abort();
    } else {
      callerSignal.addEventListener("abort", onCallerAbort, { once: true });
    }
  }
  const didTimeout = () => timedOut && !(callerSignal?.aborted ?? false);
  return {
    signal: controller.signal,
    timedOut: didTimeout,
    race: <T>(promise: Promise<T>) => {
      let onAbort: (() => void) | undefined;
      const timeoutPromise = new Promise<never>((_resolve, reject) => {
        if (didTimeout()) {
          reject(new DOMException("The request timed out.", "TimeoutError"));
          return;
        }
        onAbort = () => {
          if (didTimeout()) {
            reject(new DOMException("The request timed out.", "TimeoutError"));
          }
        };
        controller.signal.addEventListener("abort", onAbort, { once: true });
      });
      void timeoutPromise.catch(() => undefined);
      void promise.catch(() => undefined);
      return Promise.race([promise, timeoutPromise]).finally(() => {
        if (onAbort !== undefined) controller.signal.removeEventListener("abort", onAbort);
      });
    },
    cleanup: () => {
      clearTimeout(timer);
      callerSignal?.removeEventListener("abort", onCallerAbort);
    },
  };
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
function prepare(
  method: string,
  { body, version, signal, session: withSession, headers: extraHeaders }: Options,
): RequestInit {
  try {
    const headers = new Headers({ Accept: "application/json" });
    if (method !== "GET") {
      for (const [name, value] of Object.entries(forgeryHeader)) headers.set(name, value);
    }
    if (withSession !== false && expectedAccount !== undefined) {
      headers.set("X-UDNS-Account", addressPart(expectedAccount));
    }
    if (extraHeaders !== undefined) {
      for (const [name, value] of Object.entries(extraHeaders)) headers.set(name, value);
    }
    if (body !== undefined) headers.set("Content-Type", "application/json");
    // A version that no header can have, from a server that is not well, is refused here.
    if (version === null) headers.set("If-None-Match", "*");
    else if (version !== undefined) headers.set("If-Match", `"${version}"`);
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
  const { signal, timeoutMs = defaultTimeoutMs } = options;
  const change: Asked =
    method === "GET" || options.harmless === true ? undefined : { secret: options.secret };
  const timeout = withTimeout(signal, timeoutMs);
  try {
    const request = prepare(method, { ...options, signal: timeout.signal });
    const offline = isOffline();
    const during = signIns;
    let response: Response;
    try {
      response = await timeout.race(transport(`/api/v1${path}`, request));
    } catch (error) {
      if (signal?.aborted) throw error;
      if (timeout.timedOut()) throw noAnswer(change, true);
      throw noAnswer(change, !(offline && isOffline()));
    }
    if (response.type === "opaqueredirect" || response.redirected) throw redirected(change);
    let body: unknown;
    if (response.status !== 204) {
      try {
        body = await timeout.race(response.json());
      } catch (error) {
        if (signal?.aborted) throw error;
        if (timeout.timedOut()) throw noAnswer(change, true);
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
    // A late answer about the session before this one says nothing of this one.
    if (during === signIns) {
      if (isProblem(problem, "authentication_required") || isProblem(problem, "wrong_account")) {
        session?.ended();
      }
      if (isProblem(problem, "forbidden")) session?.forbidden();
    }
    const uncertain = change !== undefined && !nothingDone(problem);
    throw new ApiError(problem, {
      retry: readRetry(response.headers),
      uncertain,
      result: uncertain ? unknownResult(change.secret) : undefined,
    });
  } finally {
    timeout.cleanup();
  }
}

/** Sends a GET request expecting a text response (BIND zone export, query log export, PEM artifacts). */
async function callText(
  path: string,
  expectedMedia: string | readonly string[],
  signal?: AbortSignal,
  timeoutMs = defaultTimeoutMs,
  extraHeaders?: Record<string, string>,
): Promise<string> {
  const allowed = typeof expectedMedia === "string" ? [expectedMedia] : expectedMedia;
  const timeout = withTimeout(signal, timeoutMs);
  try {
    const request = prepare("GET", { signal: timeout.signal, headers: extraHeaders });
    const headers = new Headers(request.headers);
    headers.set("Accept", `${allowed.join(", ")}, application/problem+json`);
    request.headers = headers;
    const offline = isOffline();
    const during = signIns;
    let response: Response;
    try {
      response = await timeout.race(transport(`/api/v1${path}`, request));
    } catch (error) {
      if (signal?.aborted) throw error;
      if (timeout.timedOut()) throw noAnswer(undefined, true);
      throw noAnswer(undefined, !(offline && isOffline()));
    }
    if (response.type === "opaqueredirect" || response.redirected) throw redirected(undefined);
    if (response.ok) {
      const contentType = response.headers.get("Content-Type")?.toLowerCase() ?? "";
      const media = contentType.split(";")[0]?.trim() ?? "";
      if (response.status !== 200 || !allowed.includes(media)) {
        throw foreignAnswer(response, undefined);
      }
      try {
        return await timeout.race(response.text());
      } catch (error) {
        if (signal?.aborted) throw error;
        if (timeout.timedOut()) throw noAnswer(undefined, true);
        throw foreignAnswer(response, undefined);
      }
    }
    let body: unknown;
    try {
      body = await timeout.race(response.json());
    } catch (error) {
      if (signal?.aborted) throw error;
      if (timeout.timedOut()) throw noAnswer(undefined, true);
      throw foreignAnswer(response, undefined);
    }
    const problem = readProblem(body, response.status);
    if (problem === undefined) throw foreignAnswer(response, undefined);
    if (during === signIns) {
      if (isProblem(problem, "authentication_required") || isProblem(problem, "wrong_account")) {
        session?.ended();
      }
      if (isProblem(problem, "forbidden")) session?.forbidden();
    }
    throw new ApiError(problem, { retry: readRetry(response.headers) });
  } finally {
    timeout.cleanup();
  }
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

/** Appends a single Untrusted/AnyText query parameter using RFC 3986 percent-encoding. */
function appendAnyParam(path: string, key: string, value: AnyText | undefined): string {
  if (value === undefined) return path;
  const encoded = addressPart(value);
  if (encoded === "") return path;
  const sep = path.includes("?") ? "&" : "?";
  return `${path}${sep}${encodeURIComponent(key)}=${encoded}`;
}

export interface ListPagination {
  page?: number | undefined;
  perPage?: number | "all" | undefined;
  cursor?: string | null | undefined;
  limit?: number | "all" | undefined;
}

export interface ZonesListOptions extends ListPagination {
  search?: string | undefined;
  queryLog?: boolean | undefined;
}

export interface ZoneTreeParams {
  view?: string | undefined;
  prefix?: AnyText | undefined;
  depth?: number | undefined;
  includeInherited?: boolean | undefined;
  includeDisabled?: boolean | undefined;
  limit?: number | undefined;
  cursor?: string | null | undefined;
}

export interface GroupTreeParams {
  includeDisabled?: boolean | undefined;
  limit?: number | undefined;
  cursor?: string | null | undefined;
}

export interface SearchRecordsParams {
  q: string;
  match?: SearchMatchMode | undefined;
  scope?: SearchScope | undefined;
  type?: string | undefined;
  zone?: string | undefined;
  view?: string | undefined;
  source?: SearchSource | undefined;
  includeDisabled?: boolean | undefined;
  page?: number | undefined;
  perPage?: number | undefined;
  cursor?: string | null | undefined;
  limit?: number | undefined;
}

function pageQueryParams(
  pagination: string | null | ListPagination,
): Record<string, string | null | undefined> {
  if (pagination === null || typeof pagination === "string") {
    return { cursor: pagination };
  }
  if (pagination.perPage === "all" || pagination.limit === "all") {
    return { per_page: "all" };
  }
  if (pagination.page !== undefined || pagination.perPage !== undefined) {
    return {
      page: pagination.page !== undefined ? String(pagination.page) : undefined,
      per_page: pagination.perPage !== undefined ? String(pagination.perPage) : undefined,
    };
  }
  return {
    cursor: pagination.cursor,
    limit: pagination.limit !== undefined ? String(pagination.limit) : undefined,
  };
}

/** The own switches of the server that answers, by their path: both work in the same way. */
export type ServerSwitchName = "query-log" | "debug";

export interface RRsetFilter {
  /** Part of the name. */
  search?: string;
  type?: string;
  /** Only the sets kept inactive. */
  inactive?: boolean;
  /** Named view, or empty for the default view. */
  view?: string;
  /** Include records inherited from attached Record Groups and legacy templates (F18). */
  includeInherited?: boolean;
}

export interface GroupRRsetFilter {
  search?: string;
  type?: string;
}

export interface QueryExportFilter {
  format?: "ndjson" | "csv" | undefined;
  zone?: string | undefined;
  name?: string | undefined;
  type?: string | undefined;
  rcode?: string | undefined;
  transport?: "udp" | "tcp" | "dot" | "doh" | "doh-h3" | "doq" | undefined;
  since?: string | undefined;
  until?: string | undefined;
  limit?: number | undefined;
}

export type ZoneCertArtifactFile =
  "privkey.pem" | "pubkey.pem" | "cert.pem" | "chain.pem" | "fullchain.pem" | "SHA256SUMS";

export interface PrivateDownloadOptions {
  encrypted?: boolean | undefined;
  passphrase?: string | undefined;
  pqcFormat?: PqcKeyFormat | undefined;
  signal?: AbortSignal | undefined;
}

const zonePath = (zone: AnyText) => `/zones/${addressPart(zone)}`;
const zoneCertPath = (zone: AnyText, certId?: string) =>
  certId === undefined || certId === "default"
    ? `${zonePath(zone)}/certificate`
    : `${zonePath(zone)}/certificates/${addressPart(certId)}`;
const managedKeyBase = (zone: AnyText | null | undefined, keyId: string) =>
  zone === undefined || zone === null
    ? `/keys/managed/${addressPart(keyId)}`
    : `${zonePath(zone)}/keys/${addressPart(keyId)}`;
const groupPath = (group: AnyText) => `/record-groups/${addressPart(group)}`;
const userPath = (username: AnyText) => `/users/${addressPart(username)}`;
const tenantPath = (slug: AnyText) => `/tenants/${addressPart(slug)}`;

/** Every operation of the interface, by route of specs/009. */
export const api = {
  login: async (username: Sent, password: string) => {
    const account = await call(shapes.isAccount, "POST", "/session", {
      body: { username, password } satisfies Credentials,
      harmless: true,
      session: false,
    });
    signIns += 1;
    return account;
  },
  logout: () => call(shapes.isNothing, "DELETE", "/session", { harmless: true, session: false }),
  reauthenticate: (password: string) =>
    call(shapes.isReauthenticateResponse, "POST", "/session/reauthenticate", {
      body: { password } satisfies ReauthenticateRequest,
      harmless: true,
    }),
  me: (signal?: AbortSignal) => call(shapes.isAccount, "GET", "/me", signal ? { signal } : {}),
  changePassword: (change: PasswordChange) =>
    call(shapes.isAccount, "PUT", "/me/password", { body: change }),
  status: (signal: AbortSignal, timeoutMs?: number) =>
    call(
      shapes.isStatus,
      "GET",
      "/status",
      timeoutMs === undefined ? { signal } : { signal, timeoutMs },
    ),

  zones: (search: string, cursor: string | null, signal: AbortSignal) =>
    call(shapes.isZones, "GET", query("/zones", { search, cursor }), { signal }),
  listZones: (options: ZonesListOptions, signal: AbortSignal) =>
    call(
      shapes.isZones,
      "GET",
      query("/zones", {
        search: options.search,
        query_log: options.queryLog ? "true" : undefined,
        ...pageQueryParams(options),
      }),
      { signal },
    ),
  listZonesCompact: (options: ZonesListOptions, signal: AbortSignal) =>
    call(
      shapes.isZonesCompact,
      "GET",
      query("/zones", {
        search: options.search,
        query_log: options.queryLog ? "true" : undefined,
        fields: "compact",
        ...pageQueryParams(options),
      }),
      { signal },
    ),
  /** Zones with query logging on. */
  zonesLogging: (cursor: string | null, signal: AbortSignal) =>
    call(shapes.isZones, "GET", query("/zones", { query_log: "true", cursor }), { signal }),
  zone: (zone: AnyText, signal: AbortSignal) =>
    call(shapes.isZone, "GET", zonePath(zone), { signal }),
  /** Creates all of them, or none. */
  createZones: (zones: NewZones) => call(shapes.isCreatedZones, "POST", "/zones", { body: zones }),
  deleteZone: (zone: Zone) =>
    call(shapes.isNothing, "DELETE", zonePath(zone.name), { version: zone.version }),

  rrsets: (zone: AnyText, filter: RRsetFilter, cursor: string | null, signal: AbortSignal) =>
    call(
      shapes.isRRsets,
      "GET",
      query(`${zonePath(zone)}/rrsets`, {
        search: filter.search,
        type: filter.type,
        active: filter.inactive ? "false" : undefined,
        view: filter.view,
        include_inherited: filter.includeInherited ? "true" : undefined,
        cursor,
      }),
      { signal },
    ),
  listRRsets: (
    zone: AnyText,
    filter: RRsetFilter,
    pagination: ListPagination,
    signal: AbortSignal,
  ) =>
    call(
      shapes.isRRsets,
      "GET",
      query(`${zonePath(zone)}/rrsets`, {
        search: filter.search,
        type: filter.type,
        active: filter.inactive ? "false" : undefined,
        view: filter.view,
        include_inherited: filter.includeInherited ? "true" : undefined,
        ...pageQueryParams(pagination),
      }),
      { signal },
    ),
  getRRset: (zone: AnyText, name: AnyText, type: string, view?: string, signal?: AbortSignal) =>
    call(
      shapes.isRRset,
      "GET",
      query(`${zonePath(zone)}/rrsets/${addressPart(name)}/${addressPart(type)}`, { view }),
      signal ? { signal } : {},
    ),
  putRRset: (
    zone: AnyText,
    name: AnyText,
    type: string,
    body: RRsetInput,
    version: string | null,
    view?: string,
  ) =>
    call(
      shapes.isEditResult,
      "PUT",
      query(`${zonePath(zone)}/rrsets/${addressPart(name)}/${addressPart(type)}`, { view }),
      { body, version },
    ),
  planBatch: (zone: AnyText, changes: Change[], signal: AbortSignal, view?: string) =>
    call(
      shapes.isEditResult,
      "POST",
      query(`${zonePath(zone)}/batches`, { dry_run: "true", view }),
      {
        body: { changes } satisfies NewBatch,
        signal,
        harmless: true,
      },
    ),
  saveBatch: (zone: AnyText, changes: Change[], view?: string) =>
    call(shapes.isEditResult, "POST", query(`${zonePath(zone)}/batches`, { view }), {
      body: { changes } satisfies NewBatch,
    }),

  listRecordGroups: (
    search: string,
    pagination: string | null | ListPagination,
    signal: AbortSignal,
  ) =>
    call(
      shapes.isRecordGroups,
      "GET",
      query("/record-groups", { search, ...pageQueryParams(pagination) }),
      { signal },
    ),
  getRecordGroup: (group: AnyText, signal: AbortSignal) =>
    call(shapes.isRecordGroup, "GET", groupPath(group), { signal }),
  createRecordGroup: (group: RecordGroupCreateRequest) =>
    call(shapes.isRecordGroup, "POST", "/record-groups", { body: group }),
  updateRecordGroup: (group: RecordGroup, change: RecordGroupUpdateRequest) =>
    call(shapes.isRecordGroup, "PUT", groupPath(group.name), {
      body: change,
      version: group.version,
    }),
  deleteRecordGroup: (group: RecordGroup, force = false) =>
    call(
      shapes.isNothing,
      "DELETE",
      query(groupPath(group.name), { force: force ? "true" : undefined }),
      { version: group.version },
    ),
  listGroupRRsets: (
    group: AnyText,
    filter: GroupRRsetFilter,
    pagination: string | null | ListPagination,
    signal: AbortSignal,
  ) =>
    call(
      shapes.isGroupRRsets,
      "GET",
      query(`${groupPath(group)}/rrsets`, {
        search: filter.search,
        type: filter.type,
        ...pageQueryParams(pagination),
      }),
      { signal },
    ),
  putGroupRRset: (
    group: AnyText,
    name: AnyText,
    type: string,
    body: GroupRRsetPutRequest,
    version: string | null,
  ) =>
    call(
      shapes.isGroupEditResult,
      "PUT",
      `${groupPath(group)}/rrsets/${addressPart(name)}/${addressPart(type)}`,
      { body, version },
    ),
  deleteGroupRRset: (group: AnyText, name: AnyText, type: string, version: string) =>
    call(
      shapes.isNothing,
      "DELETE",
      `${groupPath(group)}/rrsets/${addressPart(name)}/${addressPart(type)}`,
      { version },
    ),
  applyGroupBatch: (
    group: AnyText,
    changes: GroupChange[],
    options: { dryRun?: boolean; signal?: AbortSignal } = {},
  ) =>
    call(
      shapes.isGroupEditResult,
      "POST",
      query(`${groupPath(group)}/batches`, { dry_run: options.dryRun ? "true" : undefined }),
      {
        body: { changes } satisfies GroupBatchRequest,
        ...(options.signal !== undefined ? { signal: options.signal } : {}),
        ...(options.dryRun ? { harmless: true } : {}),
      },
    ),
  listGroupZones: (group: AnyText, cursor: string | null, signal: AbortSignal) =>
    call(shapes.isGroupZones, "GET", query(`${groupPath(group)}/zones`, { cursor }), { signal }),
  attachRecordGroup: (group: AnyText, body: GroupAttachRequest) =>
    call(shapes.isGroupLinkResult, "POST", `${groupPath(group)}/attach`, { body }),
  detachRecordGroup: (group: AnyText, body: GroupDetachRequest) =>
    call(shapes.isGroupLinkResult, "POST", `${groupPath(group)}/detach`, { body }),
  listGroupHistory: (group: AnyText, name: string, cursor: string | null, signal: AbortSignal) =>
    call(shapes.isGroupHistory, "GET", query(`${groupPath(group)}/history`, { name, cursor }), {
      signal,
    }),
  restoreGroup: (
    group: AnyText,
    target: RestoreTarget,
    options:
      | { dryRun: true; signal?: AbortSignal }
      | { dryRun?: false; version: string; signal?: AbortSignal },
  ) =>
    call(
      shapes.isGroupEditResult,
      "POST",
      query(`${groupPath(group)}/restore`, { dry_run: options.dryRun ? "true" : undefined }),
      {
        body: target,
        ...(options.dryRun ? { harmless: true } : { version: options.version }),
        ...(options.signal !== undefined ? { signal: options.signal } : {}),
      },
    ),

  listViews: (zone: AnyText, signal: AbortSignal) =>
    call(shapes.isViewList, "GET", `${zonePath(zone)}/views`, { signal }),
  getView: (zone: AnyText, view: string, signal: AbortSignal) =>
    call(shapes.isView, "GET", `${zonePath(zone)}/views/${addressPart(view)}`, { signal }),
  createView: (zone: AnyText, view: NewView) =>
    call(shapes.isView, "POST", `${zonePath(zone)}/views`, { body: view }),
  updateView: (zone: AnyText, view: View, change: ViewUpdate) =>
    call(shapes.isView, "PUT", `${zonePath(zone)}/views/${addressPart(view.name)}`, {
      body: change,
      version: view.version,
    }),
  deleteView: (zone: AnyText, view: View) =>
    call(shapes.isNothing, "DELETE", `${zonePath(zone)}/views/${addressPart(view.name)}`, {
      version: view.version,
    }),

  listGenerateRules: (zone: AnyText, view?: string, signal?: AbortSignal) =>
    call(
      shapes.isGenerateRuleList,
      "GET",
      query(`${zonePath(zone)}/generate`, { view }),
      signal ? { signal } : {},
    ),
  createGenerateRule: (
    zone: AnyText,
    input: GenerateRuleInput,
    options: {
      dryRun?: boolean | undefined;
      view?: string | undefined;
      signal?: AbortSignal | undefined;
    } = {},
  ) =>
    call(
      shapes.isGenerateRuleCreateResult,
      "POST",
      query(`${zonePath(zone)}/generate`, {
        dry_run: options.dryRun ? "true" : undefined,
        view: options.view,
      }),
      {
        body: input,
        ...(options.signal !== undefined ? { signal: options.signal } : {}),
        ...(options.dryRun ? { harmless: true } : {}),
      },
    ),
  updateGenerateRule: (
    zone: AnyText,
    id: string,
    input: GenerateRuleInput,
    ifMatch: string,
    view?: string,
  ) =>
    call(
      shapes.isGenerateRule,
      "PUT",
      query(`${zonePath(zone)}/generate/${addressPart(id)}`, { view }),
      { body: input, version: ifMatch },
    ),
  deleteGenerateRule: (zone: AnyText, id: string, ifMatch?: string | null, view?: string) =>
    call(
      shapes.isNothing,
      "DELETE",
      query(`${zonePath(zone)}/generate/${addressPart(id)}`, { view }),
      ifMatch !== undefined && ifMatch !== null && ifMatch !== "" ? { version: ifMatch } : {},
    ),
  previewGenerateRule: (
    zone: AnyText,
    req: GeneratePreviewRequest,
    view?: string,
    signal?: AbortSignal,
  ) =>
    call(
      shapes.isGeneratePreviewResult,
      "POST",
      query(`${zonePath(zone)}/generate/preview`, { view }),
      {
        body: req,
        harmless: true,
        ...(signal !== undefined ? { signal } : {}),
      },
    ),

  /** `name` is a whole one, or "" for every name. */
  history: (
    zone: AnyText,
    name: string,
    cursor: string | null,
    signal: AbortSignal,
    view?: string,
  ) =>
    call(shapes.isBatches, "GET", query(`${zonePath(zone)}/history`, { name, cursor, view }), {
      signal,
    }),
  planRestore: (zone: AnyText, target: RestoreTarget, signal: AbortSignal, view?: string) =>
    call(
      shapes.isEditResult,
      "POST",
      query(`${zonePath(zone)}/restore`, { dry_run: "true", view }),
      {
        body: target,
        signal,
        harmless: true,
      },
    ),
  /** `version` is the `content_version` of the plan. */
  restore: (zone: AnyText, target: RestoreTarget, version: string, view?: string) =>
    call(shapes.isEditResult, "POST", query(`${zonePath(zone)}/restore`, { view }), {
      body: target,
      version,
    }),

  dnssec: (zone: AnyText, signal: AbortSignal) =>
    call(shapes.isDnssec, "GET", `${zonePath(zone)}/dnssec`, { signal }),
  dnssecAction: (zone: AnyText, action: DnssecAction, version: string, body: DnssecOptions = {}) =>
    call(shapes.isDnssec, "POST", `${zonePath(zone)}/dnssec/${action}`, { body, version }),
  importDnssecKey: (zone: AnyText, version: string, body: DnssecKeyImportRequest) =>
    call(shapes.isDnssec, "POST", `${zonePath(zone)}/dnssec/keys/import`, { body, version }),
  exportDnssecKey: (zone: AnyText, keyId: string, body: DnssecKeyExportRequest) =>
    call(
      shapes.isDnssecKeyExportResponse,
      "POST",
      `${zonePath(zone)}/dnssec/keys/${addressPart(keyId)}/export`,
      { body, harmless: true },
    ),

  setZoneQueryLog: (zone: Zone, change: ZoneSwitchChange) =>
    call(shapes.isZone, "PUT", `${zonePath(zone.name)}/query-log`, {
      body: change,
      version: zone.version,
    }),
  setZoneEcs: (zone: Zone, change: ZoneEcsChange) =>
    call(shapes.isZone, "PUT", `${zonePath(zone.name)}/ecs`, {
      body: change,
      version: zone.version,
    }),
  setZoneOptions: (zone: Zone, change: ZoneOptionsChange) =>
    call(shapes.isZone, "PUT", `${zonePath(zone.name)}/options`, {
      body: change,
      version: zone.version,
    }),
  importZone: (zone: AnyText, body: ImportZoneInput, dryRun = false, view?: string) =>
    call(
      shapes.isImportZoneResult,
      "POST",
      query(`${zonePath(zone)}/import`, { dry_run: dryRun ? "true" : undefined, view }),
      { body, harmless: dryRun },
    ),
  exportZone: (zone: AnyText, signal?: AbortSignal, view?: string) =>
    callText(query(`${zonePath(zone)}/export`, { view }), "text/plain", signal),
  cloneZone: (zone: AnyText, target: Sent) =>
    call(shapes.isZone, "POST", `${zonePath(zone)}/clone`, {
      body: { target } satisfies CloneZoneInput,
    }),
  setZoneTransfer: (zone: Zone, change: ZoneTransferChange) =>
    call(shapes.isZone, "PUT", `${zonePath(zone.name)}/transfer`, {
      body: change,
      version: zone.version,
    }),
  transferStatus: (zone: AnyText, signal: AbortSignal) =>
    call(shapes.isTransferStatus, "GET", `${zonePath(zone)}/transfer-status`, { signal }),
  resyncZone: (zone: AnyText) => call(shapes.isTransferStatus, "POST", `${zonePath(zone)}/resync`),
  notifyZone: (zone: AnyText) => call(shapes.isNotifyResult, "POST", `${zonePath(zone)}/notify`),
  catalogMembers: (zone: AnyText, signal: AbortSignal) =>
    call(shapes.isCatalogMembers, "GET", `${zonePath(zone)}/catalog-members`, { signal }),
  addCatalogMember: (zone: Zone, member: NewCatalogMember) =>
    call(shapes.isCatalogMembers, "POST", `${zonePath(zone.name)}/catalog-members`, {
      body: member,
      version: zone.version,
    }),
  deleteCatalogMember: (zone: Zone, member: AnyText) =>
    call(
      shapes.isNothing,
      "DELETE",
      `${zonePath(zone.name)}/catalog-members/${addressPart(member)}`,
      { version: zone.version },
    ),

  tsigKeys: (zone: AnyText, cursor: string | null, signal: AbortSignal) =>
    call(shapes.isTsigKeys, "GET", query(`${zonePath(zone)}/tsig-keys`, { cursor }), { signal }),
  createTsigKey: (zone: AnyText, key: NewTsigKey) =>
    call(shapes.isCreatedTsigKey, "POST", `${zonePath(zone)}/tsig-keys`, {
      body: key,
      secret: "key",
    }),
  updateTsigKey: (zone: AnyText, key: TsigKey, body: TsigKeyUpdateRequest) =>
    call(shapes.isTsigKey, "PUT", `${zonePath(zone)}/tsig-keys/${addressPart(key.id)}`, {
      body,
      version: key.version,
    }),
  rotateTsigKey: (zone: AnyText, key: TsigKey, body: TsigKeyRotateRequest) =>
    call(
      shapes.isRotatedTsigKey,
      "POST",
      `${zonePath(zone)}/tsig-keys/${addressPart(key.id)}/rotate`,
      {
        body,
        version: key.version,
        secret: "key",
      },
    ),
  exportTsigKey: (zone: AnyText, keyId: string, body: TsigKeyExportRequest) =>
    call(
      shapes.isTsigKeyExportResponse,
      "POST",
      `${zonePath(zone)}/tsig-keys/${addressPart(keyId)}/export`,
      { body, harmless: true },
    ),
  deleteTsigKey: (zone: AnyText, key: TsigKey) =>
    call(shapes.isNothing, "DELETE", `${zonePath(zone)}/tsig-keys/${addressPart(key.id)}`, {
      version: key.version,
    }),

  keysSummary: (signal: AbortSignal) => call(shapes.isKeysSummary, "GET", "/keys", { signal }),
  allDnssecKeys: (zone: string, cursor: string | null, signal: AbortSignal) =>
    call(shapes.isDnssecKeyInventory, "GET", query("/keys/dnssec", { zone, cursor }), { signal }),
  allTsigKeys: (zone: string, cursor: string | null, signal: AbortSignal) =>
    call(shapes.isTsigKeyInventory, "GET", query("/keys/tsig", { zone, cursor }), { signal }),
  tlsStatus: (signal: AbortSignal) => call(shapes.isTlsStatus, "GET", "/keys/tls", { signal }),
  installTlsCertificate: (body: TlsCertificateInstallRequest) =>
    call(shapes.isTlsCertificateInstallResponse, "PUT", "/keys/tls/certificate", { body }),
  generateTlsCsr: (body: TlsCsrRequest) =>
    call(shapes.isTlsCsrResponse, "POST", "/keys/tls/csr", { body }),
  cancelTlsCsr: () => call(shapes.isNothing, "DELETE", "/keys/tls/csr"),
  exportTlsKey: (body: TlsKeyExportRequest) =>
    call(shapes.isTlsKeyExportResponse, "POST", "/keys/tls/export", { body, harmless: true }),
  renewAcmeCertificate: () => call(shapes.isTlsStatus, "POST", "/keys/tls/acme/renew"),
  rollAcmeAccountKey: () =>
    call(shapes.isAcmeAccountRollResponse, "POST", "/keys/tls/acme/roll-account-key"),
  systemKeysStatus: (signal: AbortSignal) =>
    call(shapes.isSystemKeysStatus, "GET", "/keys/system", { signal }),
  generateSystemSecret: () =>
    call(shapes.isGeneratedSecretResponse, "POST", "/keys/system/generate-secret", {
      harmless: true,
    }),
  rotateMasterKey: (body: MasterKeyRotateRequest) =>
    call(shapes.isMasterKeyRotateResponse, "POST", "/keys/system/rotate-master-key", { body }),

  tokens: (cursor: string | null, signal: AbortSignal) =>
    call(shapes.isTokens, "GET", query("/tokens", { cursor }), { signal }),
  createToken: (token: NewToken) =>
    call(shapes.isCreatedToken, "POST", "/tokens", { body: token, secret: "token" }),
  deleteToken: (token: Token) =>
    call(shapes.isNothing, "DELETE", `/tokens/${addressPart(token.id)}`, {
      version: token.version,
    }),

  users: (cursor: string | null, signal: AbortSignal) =>
    call(shapes.isUsers, "GET", query("/users", { cursor }), { signal }),
  user: (username: AnyText, signal: AbortSignal) =>
    call(shapes.isUser, "GET", userPath(username), { signal }),
  createUser: (user: NewUser) => call(shapes.isUser, "POST", "/users", { body: user }),
  updateUser: (user: User, change: UserChange) =>
    call(shapes.isUser, "PATCH", userPath(user.username), { body: change, version: user.version }),
  deleteUser: (user: User) =>
    call(shapes.isNothing, "DELETE", userPath(user.username), { version: user.version }),
  permissions: (username: AnyText, cursor: string | null, signal: AbortSignal) =>
    call(shapes.isPermissions, "GET", query(`${userPath(username)}/permissions`, { cursor }), {
      signal,
    }),
  getPermission: (username: AnyText, zone: AnyText, signal?: AbortSignal) =>
    call(
      shapes.isPermission,
      "GET",
      `${userPath(username)}/permissions/${addressPart(zone)}`,
      signal ? { signal } : {},
    ),
  /** `current` is the permission being replaced, or null for a new one. */
  setPermission: (
    username: AnyText,
    zone: AnyText,
    input: ZoneRole | PermissionInput,
    current: Permission | null,
  ) =>
    call(shapes.isPermission, "PUT", `${userPath(username)}/permissions/${addressPart(zone)}`, {
      body: (typeof input === "string" ? { role: input } : input) satisfies PermissionInput,
      version: current?.version ?? null,
    }),
  deletePermission: (username: AnyText, permission: Permission) =>
    call(
      shapes.isNothing,
      "DELETE",
      `${userPath(username)}/permissions/${addressPart(permission.zone)}`,
      { version: permission.version },
    ),

  listGroupPermissions: (username: AnyText, cursor: string | null, signal: AbortSignal) =>
    call(
      shapes.isGroupPermissions,
      "GET",
      query(`${userPath(username)}/group-permissions`, { cursor }),
      { signal },
    ),
  getGroupPermission: (username: AnyText, group: AnyText, signal?: AbortSignal) =>
    call(
      shapes.isGroupPermission,
      "GET",
      `${userPath(username)}/group-permissions/${addressPart(group)}`,
      signal ? { signal } : {},
    ),
  setGroupPermission: (
    username: AnyText,
    group: AnyText,
    role: GroupRole,
    current: GroupPermission | null,
  ) =>
    call(
      shapes.isGroupPermission,
      "PUT",
      `${userPath(username)}/group-permissions/${addressPart(group)}`,
      {
        body: { role } satisfies GroupPermissionInput,
        version: current?.version ?? null,
      },
    ),
  deleteGroupPermission: (username: AnyText, permission: GroupPermission) =>
    call(
      shapes.isNothing,
      "DELETE",
      `${userPath(username)}/group-permissions/${addressPart(permission.group)}`,
      { version: permission.version },
    ),

  listTenants: (cursor: string | null, signal: AbortSignal) =>
    call(shapes.isTenants, "GET", query("/tenants", { cursor }), { signal }),
  createTenant: (tenant: NewTenant) => call(shapes.isTenant, "POST", "/tenants", { body: tenant }),
  getTenant: (slug: AnyText, signal: AbortSignal) =>
    call(shapes.isTenant, "GET", tenantPath(slug), { signal }),
  updateTenant: (tenant: Tenant, change: TenantUpdate) =>
    call(shapes.isTenant, "PUT", tenantPath(tenant.slug), {
      body: change,
      version: tenant.version,
    }),
  deleteTenant: (tenant: Tenant, force = false) =>
    call(
      shapes.isNothing,
      "DELETE",
      query(tenantPath(tenant.slug), { force: force ? "true" : undefined }),
      { version: tenant.version },
    ),
  listTenantMembers: (slug: AnyText, cursor: string | null, signal: AbortSignal) =>
    call(shapes.isTenantMembers, "GET", query(`${tenantPath(slug)}/members`, { cursor }), {
      signal,
    }),
  getTenantMember: (slug: AnyText, username: AnyText, signal?: AbortSignal) =>
    call(
      shapes.isTenantMember,
      "GET",
      `${tenantPath(slug)}/members/${addressPart(username)}`,
      signal ? { signal } : {},
    ),
  setTenantMember: (
    slug: AnyText,
    username: AnyText,
    role: TenantRole,
    current: TenantMember | null,
  ) =>
    call(shapes.isTenantMember, "PUT", `${tenantPath(slug)}/members/${addressPart(username)}`, {
      body: { role } satisfies TenantMemberInput,
      version: current?.version ?? null,
    }),
  deleteTenantMember: (slug: AnyText, member: TenantMember) =>
    call(
      shapes.isNothing,
      "DELETE",
      `${tenantPath(slug)}/members/${addressPart(member.username)}`,
      { version: member.version },
    ),

  servers: (cursor: string | null, signal: AbortSignal) =>
    call(shapes.isServers, "GET", query("/servers", { cursor }), { signal }),
  retireServer: (server: Server) =>
    call(shapes.isNothing, "DELETE", `/servers/${addressPart(server.id)}`, {
      version: server.version,
    }),

  serverSwitch: (name: ServerSwitchName, signal: AbortSignal) =>
    call(shapes.isServerSwitch, "GET", `/${name}`, { signal }),
  setServerSwitch: (name: ServerSwitchName, current: ServerSwitch, change: ServerSwitchChange) =>
    call(shapes.isServerSwitch, "PUT", `/${name}`, { body: change, version: current.version }),
  /** `zone` is a whole zone name, or "" for every zone. */
  queryLogEntries: (zone: string, cursor: string | null, signal: AbortSignal) =>
    call(shapes.isQueryLog, "GET", query("/query-log/entries", { zone, cursor }), { signal }),
  exportQueries: (filter: QueryExportFilter = {}, signal?: AbortSignal) => {
    const format = filter.format ?? "ndjson";
    const expectedMedia = format === "csv" ? "text/csv" : "application/x-ndjson";
    return callText(
      query("/query-log/export", {
        format,
        zone: filter.zone,
        name: filter.name,
        type: filter.type,
        rcode: filter.rcode,
        transport: filter.transport,
        since: filter.since,
        until: filter.until,
        limit: filter.limit === undefined ? undefined : String(filter.limit),
      }),
      expectedMedia,
      signal,
    );
  },
  /** `account` is a whole user name, or "" for everybody. */
  audit: (account: string, cursor: string | null, signal: AbortSignal) =>
    call(shapes.isAudit, "GET", query("/audit", { account, cursor }), { signal }),
  accessLog: (account: string, cursor: string | null, signal: AbortSignal) =>
    call(shapes.isAccessLog, "GET", query("/access-log", { account, cursor }), { signal }),

  // --- F22 Navigation: Domain Tree and Global Search ---
  getDomainTree: (signal: AbortSignal, options: { includeDisabled?: boolean } = {}) =>
    call(
      shapes.isDomainTree,
      "GET",
      query("/tree", {
        include_disabled: options.includeDisabled === false ? "false" : undefined,
      }),
      { signal },
    ),
  getZoneTree: (zone: AnyText, params: ZoneTreeParams, signal: AbortSignal) => {
    const base = query(`/tree/zone/${addressPart(zone)}`, {
      view: params.view,
      depth: params.depth !== undefined ? String(params.depth) : undefined,
      include_inherited: params.includeInherited === false ? "false" : undefined,
      include_disabled: params.includeDisabled === false ? "false" : undefined,
      limit: params.limit !== undefined ? String(params.limit) : undefined,
      cursor: params.cursor,
    });
    return call(shapes.isZoneTree, "GET", appendAnyParam(base, "prefix", params.prefix), {
      signal,
    });
  },
  getGroupTree: (group: AnyText, params: GroupTreeParams, signal: AbortSignal) =>
    call(
      shapes.isGroupTree,
      "GET",
      query(`/tree/group/${addressPart(group)}`, {
        include_disabled: params.includeDisabled === false ? "false" : undefined,
        limit: params.limit !== undefined ? String(params.limit) : undefined,
        cursor: params.cursor,
      }),
      { signal },
    ),
  searchRecords: (params: SearchRecordsParams, signal: AbortSignal) =>
    call(
      shapes.isSearchRecordsPage,
      "GET",
      query("/search/records", {
        q: params.q,
        match: params.match !== undefined && params.match !== "auto" ? params.match : undefined,
        scope: params.scope !== undefined && params.scope !== "name" ? params.scope : undefined,
        type: params.type,
        zone: params.zone,
        view: params.view,
        source: params.source !== undefined && params.source !== "all" ? params.source : undefined,
        include_disabled: params.includeDisabled === false ? "false" : undefined,
        page: params.page !== undefined ? String(params.page) : undefined,
        per_page: params.perPage !== undefined ? String(params.perPage) : undefined,
        cursor: params.cursor,
        limit: params.limit !== undefined ? String(params.limit) : undefined,
      }),
      { signal },
    ),

  // --- F23 Zone Certificates and Managed Asymmetric / PQC Keys ---
  zoneCertificate: (zone: AnyText, signal: AbortSignal) =>
    call(shapes.isZoneCertificate, "GET", `${zonePath(zone)}/certificate`, { signal }),
  listZoneCertificates: (
    zone: AnyText,
    pagination: string | null | ListPagination,
    signal: AbortSignal,
  ) =>
    call(
      shapes.isZoneCertificates,
      "GET",
      query(`${zonePath(zone)}/certificates`, pageQueryParams(pagination)),
      { signal },
    ),
  getZoneCertificate: (zone: AnyText, certId: string, signal: AbortSignal) =>
    call(shapes.isZoneCertificate, "GET", zoneCertPath(zone, certId), { signal }),
  createRecordCertificate: (zone: AnyText, body: CreateRecordCertRequest) =>
    call(shapes.isZoneCertificate, "POST", `${zonePath(zone)}/certificates`, { body }),
  configureZoneCertificate: (
    zone: AnyText,
    certId: string,
    body: ConfigureZoneCertRequest,
    version?: string | null,
  ) =>
    call(
      shapes.isZoneCertificate,
      "PUT",
      certId === "default"
        ? `${zonePath(zone)}/certificate/config`
        : `${zonePath(zone)}/certificates/${addressPart(certId)}`,
      {
        body,
        ...(version !== undefined && version !== null && version !== "" ? { version } : {}),
      },
    ),
  renewZoneCertificate: (zone: AnyText, certId = "default") =>
    call(shapes.isZoneCertificate, "POST", `${zoneCertPath(zone, certId)}/renew`),
  revokeZoneCertificate: (zone: AnyText, certId: string, body: RevokeZoneCertRequest) =>
    call(shapes.isZoneCertificate, "POST", `${zoneCertPath(zone, certId)}/revoke`, { body }),
  uploadZoneCertificate: (
    zone: AnyText,
    certId: string,
    body: UploadZoneCertRequest,
    version?: string | null,
  ) =>
    call(shapes.isZoneCertificate, "PUT", `${zoneCertPath(zone, certId)}/upload`, {
      body,
      ...(version !== undefined && version !== null && version !== "" ? { version } : {}),
    }),
  deleteZoneCertificate: (
    zone: AnyText,
    certId: string,
    options: { keepHistory?: boolean; version?: string | null } = {},
  ) =>
    call(
      shapes.isNothing,
      "DELETE",
      query(zoneCertPath(zone, certId), {
        keep_history: options.keepHistory ? "true" : undefined,
      }),
      options.version !== undefined && options.version !== null && options.version !== ""
        ? { version: options.version }
        : {},
    ),
  zoneCertificateBundle: (
    zone: AnyText,
    certId = "default",
    options: PrivateDownloadOptions = {},
  ) =>
    call(
      shapes.isZoneCertificateBundle,
      "GET",
      query(`${zoneCertPath(zone, certId)}/bundle`, {
        encrypted: options.encrypted ? "true" : undefined,
        pqc_format: options.pqcFormat,
      }),
      {
        ...(options.signal !== undefined ? { signal: options.signal } : {}),
        ...(options.passphrase !== undefined && options.passphrase !== ""
          ? { headers: { "X-UDNS-Export-Passphrase": options.passphrase } }
          : {}),
      },
    ),
  zoneCertificateFile: (
    zone: AnyText,
    certId: string,
    file: ZoneCertArtifactFile,
    options: PrivateDownloadOptions = {},
  ) =>
    callText(
      query(`${zoneCertPath(zone, certId)}/files/${addressPart(file)}`, {
        encrypted: options.encrypted ? "true" : undefined,
        pqc_format: options.pqcFormat,
      }),
      ["application/x-pem-file", "text/plain"],
      options.signal,
      defaultTimeoutMs,
      options.passphrase !== undefined && options.passphrase !== ""
        ? { "X-UDNS-Export-Passphrase": options.passphrase }
        : undefined,
    ),
  zoneCertificateHistory: (
    zone: AnyText,
    certId: string,
    pagination: string | null | ListPagination,
    signal: AbortSignal,
  ) =>
    call(
      shapes.isZoneCertificateHistory,
      "GET",
      query(`${zoneCertPath(zone, certId)}/history`, pageQueryParams(pagination)),
      { signal },
    ),
  zoneCertificateVersion: (
    zone: AnyText,
    certId: string,
    version: number,
    options: PrivateDownloadOptions & { includePrivate?: boolean } = {},
  ) =>
    call(
      shapes.isZoneCertificateVersionDetail,
      "GET",
      query(`${zoneCertPath(zone, certId)}/history/${String(version)}`, {
        include_private: options.includePrivate ? "true" : undefined,
        encrypted: options.encrypted ? "true" : undefined,
        pqc_format: options.pqcFormat,
      }),
      {
        ...(options.signal !== undefined ? { signal: options.signal } : {}),
        ...(options.passphrase !== undefined && options.passphrase !== ""
          ? { headers: { "X-UDNS-Export-Passphrase": options.passphrase } }
          : {}),
      },
    ),

  allZoneCertificates: (
    filter: { zone?: string | undefined; status?: ZoneCertStatus | "" | undefined },
    pagination: string | null | ListPagination,
    signal: AbortSignal,
  ) =>
    call(
      shapes.isZoneCertInventoryPage,
      "GET",
      query("/keys/zone-certificates", {
        zone: filter.zone,
        status: filter.status !== "" ? filter.status : undefined,
        ...pageQueryParams(pagination),
      }),
      { signal },
    ),
  zoneCertProfiles: (signal: AbortSignal) =>
    call(shapes.isZoneCertProfilesResponse, "GET", "/keys/zone-certificates/profiles", { signal }),
  rollZoneAcmeAccountKey: (profile: string, body: RollZoneAcmeAccountKeyRequest = {}) =>
    call(
      shapes.isRollZoneAcmeAccountKeyResponse,
      "POST",
      `/keys/zone-certificates/accounts/${addressPart(profile)}/roll-key`,
      { body },
    ),

  listZoneManagedKeys: (
    zone: AnyText,
    pagination: string | null | ListPagination,
    signal: AbortSignal,
  ) =>
    call(
      shapes.isManagedKeys,
      "GET",
      query(`${zonePath(zone)}/keys`, pageQueryParams(pagination)),
      { signal },
    ),
  allManagedKeys: (
    filter: { zone?: string | undefined; scope?: "all" | "zone" | "global" | undefined },
    pagination: string | null | ListPagination,
    signal: AbortSignal,
  ) =>
    call(
      shapes.isManagedKeys,
      "GET",
      query("/keys/managed", {
        zone: filter.zone,
        scope: filter.scope,
        ...pageQueryParams(pagination),
      }),
      { signal },
    ),
  createManagedKey: (zone: AnyText | null | undefined, body: CreateManagedKeyRequest) =>
    call(
      shapes.isManagedKeyDetail,
      "POST",
      zone === undefined || zone === null ? "/keys/managed" : `${zonePath(zone)}/keys`,
      { body },
    ),
  getManagedKey: (zone: AnyText | null | undefined, keyId: string, signal: AbortSignal) =>
    call(shapes.isManagedKeyDetail, "GET", managedKeyBase(zone, keyId), { signal }),
  updateManagedKey: (
    zone: AnyText | null | undefined,
    keyId: string,
    body: UpdateManagedKeyRequest,
    version?: string | null,
  ) =>
    call(shapes.isManagedKey, "PUT", managedKeyBase(zone, keyId), {
      body,
      ...(version !== undefined && version !== null && version !== "" ? { version } : {}),
    }),
  deleteManagedKey: (zone: AnyText | null | undefined, keyId: string, version?: string | null) =>
    call(
      shapes.isNothing,
      "DELETE",
      managedKeyBase(zone, keyId),
      version !== undefined && version !== null && version !== "" ? { version } : {},
    ),
  rotateManagedKey: (
    zone: AnyText | null | undefined,
    keyId: string,
    body: RotateManagedKeyRequest,
  ) => call(shapes.isManagedKeyDetail, "POST", `${managedKeyBase(zone, keyId)}/rotate`, { body }),
  listManagedKeyVersions: (
    zone: AnyText | null | undefined,
    keyId: string,
    pagination: string | null | ListPagination,
    signal: AbortSignal,
  ) =>
    call(
      shapes.isManagedKeyVersions,
      "GET",
      query(`${managedKeyBase(zone, keyId)}/versions`, pageQueryParams(pagination)),
      { signal },
    ),
  getManagedKeyPrivate: (
    zone: AnyText | null | undefined,
    keyId: string,
    version: number | "latest",
    options: PrivateDownloadOptions = {},
  ) =>
    call(
      shapes.isManagedKeyPrivateResponse,
      "GET",
      query(`${managedKeyBase(zone, keyId)}/versions/${String(version)}/private`, {
        pqc_format: options.pqcFormat,
        encrypted: options.encrypted ? "true" : undefined,
      }),
      {
        ...(options.signal !== undefined ? { signal: options.signal } : {}),
        ...(options.passphrase !== undefined && options.passphrase !== ""
          ? { headers: { "X-UDNS-Export-Passphrase": options.passphrase } }
          : {}),
      },
    ),
  exportManagedKey: (
    zone: AnyText | null | undefined,
    keyId: string,
    version: number | "latest",
    body: ManagedKeyExportRequest,
  ) =>
    call(
      shapes.isManagedKeyPrivateResponse,
      "POST",
      `${managedKeyBase(zone, keyId)}/versions/${String(version)}/export`,
      { body, harmless: true },
    ),
  generateManagedKeyCsr: (
    zone: AnyText | null | undefined,
    keyId: string,
    body: ManagedKeyCsrRequest,
  ) =>
    call(shapes.isManagedKeyCsrResponse, "POST", `${managedKeyBase(zone, keyId)}/csr`, {
      body,
      harmless: true,
    }),
};
