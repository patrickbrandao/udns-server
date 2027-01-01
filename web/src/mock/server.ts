import { statusOf, type ProblemCode } from "../api/problem";
import { isInstant } from "../api/shapes";
import type { Transport } from "../api/transport";
import type {
  Account,
  AcmeAccountRollResponse,
  CapabilityName,
  CatalogMembers,
  Change,
  CloneZoneInput,
  ConfigureZoneCertRequest,
  CreateManagedKeyRequest,
  CreateRecordCertRequest,
  CreatedToken,
  CreatedTsigKey,
  CreatedZones,
  Credentials,
  DefaultViewRole,
  DnssecAction,
  DnssecKeyExportRequest,
  DnssecKeyExportResponse,
  DnssecKeyImportRequest,
  DnssecKeyInventoryItem,
  DnssecOptions,
  Dnssec,
  DomainTree,
  EditResult,
  Finding,
  GeneratedSecretResponse,
  GenerateMode,
  GenerateOverrideMode,
  GeneratePairedPreview,
  GeneratePreviewRequest,
  GeneratePreviewResult,
  GeneratePreviewRRset,
  GenerateRule,
  GenerateRuleCreateResult,
  GenerateRuleInput,
  GenerateRuleList,
  GenerateRuleStatus,
  GenerateSampleRecord,
  GenerateWarning,
  GroupAttachRequest,
  GroupBatchRequest,
  GroupChange,
  GroupCompositionWarning,
  GroupDetachRequest,
  GroupEditResult,
  GroupHistoryChange,
  GroupLinkResult,
  GroupPermission,
  GroupPermissionInput,
  GroupRole,
  GroupRRset,
  GroupRRsetPutRequest,
  GroupTargetOutcome,
  GroupTree,
  GroupTreeRecord,
  GroupZoneImpact,
  GroupZoneLink,
  HistoryChange,
  ImportZoneInput,
  ImportZoneResult,
  KeyPolicyPublic,
  KeysSummary,
  ManagedKey,
  ManagedKeyCsrRequest,
  ManagedKeyCsrResponse,
  ManagedKeyDetail,
  ManagedKeyExportRequest,
  ManagedKeyPrivateResponse,
  ManagedKeyVersion,
  MasterKeyRotateRequest,
  MasterKeyRotateResponse,
  MeTenant,
  NavigationOrigin,
  NewBatch,
  NewCatalogMember,
  NewTenant,
  NewToken,
  NewTsigKey,
  NewUser,
  NewView,
  NewZones,
  NotifyResult,
  Origin,
  Page,
  PasswordChange,
  PendingCsr,
  Permission,
  PermissionInput,
  Problem,
  ReauthenticateRequest,
  RecordGroup,
  RecordGroupCreateRequest,
  RecordGroupUpdateRequest,
  RestoreTarget,
  RevokeZoneCertRequest,
  Role,
  RollZoneAcmeAccountKeyRequest,
  RollZoneAcmeAccountKeyResponse,
  RotateManagedKeyRequest,
  RRset,
  RRsetInput,
  SearchMatchMode,
  SearchRecordMatch,
  SearchRecordsPage,
  SearchScope,
  SearchSource,
  ServerSwitch,
  ServerSwitchChange,
  Status,
  Switch,
  SystemKeysStatus,
  Tenant,
  TenantMember,
  TenantMemberInput,
  TenantRole,
  TenantUpdate,
  TlsCertificateInstallRequest,
  TlsCertificateInstallResponse,
  TlsCsrRequest,
  TlsKeyExportRequest,
  TlsKeyExportResponse,
  Token,
  TransferStatus,
  TreeRecordGroupNode,
  TreeRRsetSummary,
  TreeTldNode,
  TreeViewSummary,
  TreeZoneLeaf,
  TreeZoneNode,
  TsigAlgorithm,
  TsigKey,
  TsigKeyExportRequest,
  TsigKeyExportResponse,
  TsigKeyInventoryItem,
  TsigKeyRotateRequest,
  TsigKeyUpdateRequest,
  UpdateManagedKeyRequest,
  UploadZoneCertRequest,
  User,
  UserChange,
  View,
  ViewList,
  ViewPermission,
  ViewRole,
  ViewUpdate,
  Zone,
  ZoneCapabilities,
  ZoneCertInventoryPage,
  ZoneCertProfilesResponse,
  ZoneCertificate,
  ZoneCertificateBundle,
  ZoneCertificateVersionDetail,
  ZoneCertificateVersionSummary,
  ZoneCompact,
  ZoneEcsChange,
  ZoneKind,
  ZoneOptionsChange,
  ZoneSwitchChange,
  ZoneTransferChange,
  ZoneTransferConfig,
  ZoneTree,
  ZoneTreeBranch,
  ZoneTreeNode,
} from "./shapes";
import {
  canonicalCidr,
  compareIPBytes,
  formatIPBytes,
  parseIPRecord,
  parseIPv4,
  parseIPv6,
} from "../dns/ip";
import { contactError, contactName } from "../dns/mailbox";
import { absolute, compareNames, nameError, relative } from "../dns/names";
import { canonicalType } from "../dns/records";
import { checkGroupChanges, checkZone, passwordProblem } from "./rules";
import { scenario } from "./scenario";
import {
  ASYMMETRIC_ALGORITHMS,
  CERT_ELIGIBLE_RECORD_TYPES,
  lookupAlgorithm,
} from "../api/algorithms";
import {
  applyBatch,
  applyGroupBatchState,
  buildZoneCertVersion,
  changeOf,
  changeOfSet,
  createState,
  defaultZoneCapabilities,
  fakeHex,
  groupChangeOf,
  groupChangeOfSet,
  isoAt,
  managedKeyStorageKey,
  newKey,
  newZone,
  nextVersion,
  record,
  recordGroupHistory,
  setKey,
  syntheticPem,
  viewGroupSetIn,
  viewSet,
  viewSetIn,
  zoneCertStorageKey,
  type BatchInfo,
  type State,
  type StoredChange,
  type StoredGenerateRule,
  type StoredGroupChange,
  type StoredGroupSet,
  type StoredManagedKey,
  type StoredManagedKeyVersion,
  type StoredRecordGroup,
  type StoredSet,
  type StoredSetMeta,
  type StoredTenant,
  type StoredUser,
  type StoredView,
  type StoredZone,
  type StoredZoneCertificate,
  type StoredZoneCertVersion,
} from "./state";

/**
 * A simulated API with the operations that the interface uses. Its answers follow the contract, which
 * every test checks (src/test/contract.ts). Everything lives in memory: reloading the page starts
 * again.
 */

let state: State = createState();
/** Milliseconds each answer takes. Tests set it to 0. */
let latency = 150;

export const simulation = {
  reset(options: { latency?: number } = {}) {
    state = createState();
    latency = options.latency ?? latency;
    scenario.reset();
  },
  /** Ends the session, as 30 minutes without use do. */
  expireSession() {
    state.session = null;
  },
  /** Updates F23 key and certificate policy flags in memory for tests. */
  setPolicy(partial: Partial<KeyPolicyPublic>) {
    state.policy = { ...state.policy, ...partial };
  },
  /** Ends every DNSSEC waiting period. */
  finishWaits() {
    for (const zone of state.zones.values()) {
      if (zone.dnssec.wait_until !== null) zone.dnssec.wait_until = isoAt(-1);
    }
  },
  /** Adds synthetic zones in memory for bulk virtualization and pagination tests. */
  seedBulkZones(count: number, prefix = "bulk") {
    for (let i = 1; i <= count; i++) {
      const name = `${prefix}-${String(i).padStart(4, "0")}.example.net`;
      if (state.zones.has(name)) continue;
      newZone(state, name, ["ns1.example.net.", "ns2.example.net."], "hostmaster.example.net.", {
        time: isoAt(-(i % 30) * day - hour),
        author: "admin",
        origin: "api",
        server: "ns1",
      });
    }
  },
};

const hour = 3_600_000;
const day = 24 * hour;
const pageSize = 100;

/** The names of the statuses, which the contract asks for in the title of an error. */
const titles: Record<number, string> = {
  400: "Bad Request",
  401: "Unauthorized",
  403: "Forbidden",
  404: "Not Found",
  409: "Conflict",
  412: "Precondition Failed",
  422: "Unprocessable Entity",
  428: "Precondition Required",
  429: "Too Many Requests",
  503: "Service Unavailable",
};

/** What some errors have besides the members of every one. */
interface Extra {
  errors?: Finding[];
  conflicts?: NonNullable<Problem["conflicts"]>;
  /** The item as it is now, or null when there is none. */
  current?: unknown;
  available_at?: string;
  zone_count?: number;
  zones?: { zone: string; view: string | null }[];
}

class Failure extends Error {
  readonly problem: Problem & Extra;
  constructor(
    code: ProblemCode,
    detail: string,
    extra: Extra = {},
    /** Seconds to wait before another attempt. */
    readonly wait = 1,
  ) {
    super(detail);
    const status = statusOf(code);
    const title = titles[status] ?? "";
    this.problem = { type: "about:blank", title, status, code, detail, ...extra };
  }
}

const notFound = () => new Failure("not_found", "Not found, or not visible to this account.");
const finding = (field: string | null, detail: string, index: number | null = null): Finding => ({
  index,
  field,
  name: null,
  type: null,
  detail,
});
const invalid = (field: string, detail: string, index: number | null = null) =>
  new Failure("invalid_request", detail, { errors: [finding(field, detail, index)] });

/** An answer with more than a body and the status 200. */
class Answer {
  constructor(
    readonly status: 200 | 201 | 204,
    readonly body?: unknown,
    readonly headers: Record<string, string> = {},
  ) {}
}

/** The answer about an item, with its version in the header. */
function withTag(item: { version: string } | { content_version: string }, status: 200 | 201 = 200) {
  const version = "version" in item ? item.version : item.content_version;
  return new Answer(status, item, { ETag: `"${version}"` });
}
const created = (body: CreatedZones | CreatedToken | CreatedTsigKey) => new Answer(201, body);
const nothing = new Answer(204);

interface Context {
  method: string;
  /** Decoded segments after /api/v1. */
  path: string[];
  query: URLSearchParams;
  body: unknown;
  ifMatch: string | null;
  /** The request is only for an item that does not exist. */
  ifNone: boolean;
  /** It has the header that a page of another site cannot send. */
  fromInterface: boolean;
  /** The account that the client expects the session to belong to, if sent. */
  expectedAccount: string | null;
  /** Optional passphrase sent in X-UDNS-Export-Passphrase for encrypted downloads. */
  exportPassphrase: string | null;
}

function checkAccount(ctx: Context, user: StoredUser): void {
  if (ctx.expectedAccount === null) return;
  let decoded: string;
  try {
    decoded = decodeURIComponent(ctx.expectedAccount);
  } catch {
    throw new Failure("malformed_request", "The header X-UDNS-Account cannot be read.");
  }
  const want = decoded.trim().normalize("NFC").toLowerCase().normalize("NFC");
  if (want === "") {
    throw new Failure("malformed_request", "The header X-UDNS-Account is empty.");
  }
  if (want !== user.username) {
    throw new Failure("wrong_account", "Your session belongs to another account. Sign in again.");
  }
}

function currentUser(): StoredUser {
  const user = state.session === null ? undefined : state.users.get(state.session);
  if (user === undefined) {
    throw new Failure("authentication_required", "Your session has ended. Sign in again.");
  }
  return user;
}

const validTenantSlug = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const allCapabilityNames: readonly CapabilityName[] = [
  "manage_dnssec",
  "manage_views",
  "manage_transfers",
  "manage_tsig",
  "manage_groups_binding",
  "manage_generate",
  "manage_options",
  "manage_certificates",
  "download_certificates",
];

function unionCaps(a: ZoneCapabilities, b: ZoneCapabilities): ZoneCapabilities {
  const manageCerts = Boolean(a.manage_certificates) || Boolean(b.manage_certificates);
  return {
    manage_dnssec: a.manage_dnssec || b.manage_dnssec,
    manage_views: a.manage_views || b.manage_views,
    manage_transfers: a.manage_transfers || b.manage_transfers,
    manage_tsig: a.manage_tsig || b.manage_tsig,
    manage_groups_binding: a.manage_groups_binding || b.manage_groups_binding,
    manage_generate: a.manage_generate || b.manage_generate,
    manage_options: a.manage_options || b.manage_options,
    manage_certificates: manageCerts,
    download_certificates:
      manageCerts || Boolean(a.download_certificates) || Boolean(b.download_certificates),
  };
}

function anyCap(c: ZoneCapabilities): boolean {
  return (
    c.manage_dnssec ||
    c.manage_views ||
    c.manage_transfers ||
    c.manage_tsig ||
    c.manage_groups_binding ||
    c.manage_generate ||
    c.manage_options ||
    Boolean(c.manage_certificates) ||
    Boolean(c.download_certificates)
  );
}

const groupRank: Record<GroupRole, number> = { viewer: 1, editor: 2, group_admin: 3 };

function tenantRoleToZoneRole(role: TenantRole): Role {
  if (role === "tenant_admin") return "zone_admin";
  if (role === "tenant_editor") return "editor";
  return "viewer";
}

function tenantRoleToGroupRole(role: TenantRole): GroupRole {
  if (role === "tenant_admin") return "group_admin";
  if (role === "tenant_editor") return "editor";
  return "viewer";
}

function userTenantsOf(user: StoredUser): MeTenant[] {
  const out: MeTenant[] = [];
  for (const t of state.tenants.values()) {
    const m = t.members.get(user.username);
    if (m !== undefined) out.push({ slug: t.slug, name: t.name, role: m.role });
  }
  return out.sort((a, b) => a.slug.localeCompare(b.slug));
}

function isTenantAdminOf(user: StoredUser, slug: string | null): boolean {
  if (slug === null || slug === "") return false;
  return state.tenants.get(slug)?.members.get(user.username)?.role === "tenant_admin";
}

function isAnyTenantAdmin(user: StoredUser): boolean {
  for (const t of state.tenants.values()) {
    if (t.members.get(user.username)?.role === "tenant_admin") return true;
  }
  return false;
}

function tenantResourceCounts(slug: string): { zones: number; rrsets: number; groups: number } {
  let zonesCount = 0;
  let rrsetsCount = 0;
  let groupsCount = 0;
  for (const z of state.zones.values()) {
    if (z.tenantId === slug) {
      zonesCount += 1;
      rrsetsCount += z.sets.size;
      for (const v of z.views.values()) rrsetsCount += v.sets.size;
    }
  }
  for (const g of state.recordGroups.values()) {
    if (g.tenantId === slug) {
      groupsCount += 1;
      rrsetsCount += g.sets.size;
    }
  }
  return { zones: zonesCount, rrsets: rrsetsCount, groups: groupsCount };
}

function zoneMatchesSuffixes(zoneName: string, suffixes: string[]): boolean {
  if (suffixes.length === 0) return true;
  const low = zoneName.toLowerCase();
  return suffixes.some((s) => {
    const clean = s.toLowerCase().replace(/\.$/, "");
    return low === clean || low.endsWith(`.${clean}`);
  });
}

function groupRoleOf(user: StoredUser, group: StoredRecordGroup): GroupRole | null {
  if (user.administrator) return "group_admin";
  let best: GroupRole | null = null;
  const direct = user.groupPermissions.find((gp) => gp.group === group.name)?.role;
  if (direct !== undefined) best = direct;
  if (group.tenantId !== null) {
    const tm = state.tenants.get(group.tenantId)?.members.get(user.username);
    if (tm !== undefined) {
      const inherited = tenantRoleToGroupRole(tm.role);
      if (best === null || groupRank[inherited] > groupRank[best]) best = inherited;
    }
  }
  return best;
}

function canSeeGroup(user: StoredUser, groupName: string): boolean {
  const g = state.recordGroups.get(groupName);
  return g !== undefined && groupRoleOf(user, g) !== null;
}

interface ZoneEval {
  role: Role | undefined;
  defaultViewRole: DefaultViewRole | null;
  accessibleViews: string[];
  capabilities: ZoneCapabilities;
  viewRole: (view: string) => DefaultViewRole | null;
  isTenantAdm: boolean;
}

function evalZone(user: StoredUser, zone: StoredZone): ZoneEval {
  const sortedViewNames = [...zone.views.keys()].sort();
  if (user.administrator) {
    return {
      role: "administrator",
      defaultViewRole: "zone_admin",
      accessibleViews: sortedViewNames,
      capabilities: defaultZoneCapabilities("administrator"),
      viewRole: () => "zone_admin",
      isTenantAdm: false,
    };
  }
  const dp = user.permissions.find((p) => p.zone === zone.name);
  const tm =
    zone.tenantId === null
      ? undefined
      : state.tenants.get(zone.tenantId)?.members.get(user.username);
  const tenantRole = tm === undefined ? undefined : tenantRoleToZoneRole(tm.role);
  const isTenantAdm = tm?.role === "tenant_admin";

  if (dp?.views_mode === "explicit") {
    const viewMap = new Map<string, ViewRole>();
    for (const entry of dp.views ?? []) viewMap.set(entry.view, entry.role);
    const roleFor = (v: string): DefaultViewRole | null => {
      const r = viewMap.get(v === "" ? "@default" : v);
      return r === "viewer" || r === "editor" ? r : null;
    };
    const defRole = roleFor("");
    const accessible = sortedViewNames.filter((vn) => roleFor(vn) !== null);
    let best: Role | undefined;
    const consider = (r: DefaultViewRole | null) => {
      if (r !== null && (best === undefined || rank[r] > rank[best])) best = r;
    };
    consider(defRole);
    for (const vn of accessible) consider(roleFor(vn));
    return {
      role: best,
      defaultViewRole: defRole,
      accessibleViews: accessible,
      capabilities: dp.capabilities ?? defaultZoneCapabilities(dp.role),
      viewRole: roleFor,
      isTenantAdm: false,
    };
  }

  const dpRole = dp !== undefined && dp.role !== "none" ? dp.role : undefined;
  let effRole: Role | undefined;
  if (dpRole !== undefined && tenantRole !== undefined) {
    effRole = rank[dpRole] >= rank[tenantRole] ? dpRole : tenantRole;
  } else {
    effRole = dpRole ?? tenantRole;
  }
  if (effRole === undefined) {
    return {
      role: undefined,
      defaultViewRole: null,
      accessibleViews: [],
      capabilities: defaultZoneCapabilities("none"),
      viewRole: () => null,
      isTenantAdm: false,
    };
  }
  const dpCaps =
    dp !== undefined
      ? (dp.capabilities ?? defaultZoneCapabilities(dp.role))
      : defaultZoneCapabilities("none");
  const tenantCaps =
    tenantRole !== undefined
      ? defaultZoneCapabilities(tenantRole)
      : defaultZoneCapabilities("none");
  const effViewRole: DefaultViewRole = effRole === "administrator" ? "zone_admin" : effRole;
  return {
    role: effRole,
    defaultViewRole: effViewRole,
    accessibleViews: sortedViewNames,
    capabilities: unionCaps(dpCaps, tenantCaps),
    viewRole: () => effViewRole,
    isTenantAdm,
  };
}

function requireAdministrator(user: StoredUser): void {
  if (!user.administrator) {
    throw new Failure("forbidden", "Only administrators can do this.");
  }
}

function hasAnyZoneEditor(user: StoredUser): boolean {
  if (user.administrator) return true;
  for (const z of state.zones.values()) {
    const r = evalZone(user, z).role;
    if (r === "editor" || r === "zone_admin" || r === "administrator") return true;
  }
  return false;
}

function roleIn(user: StoredUser, zoneName: string): Role | undefined {
  if (user.administrator) return "administrator";
  const z = state.zones.get(zoneName);
  if (z === undefined) return undefined;
  return evalZone(user, z).role;
}

function visibleZone(user: StoredUser, name: string | undefined): StoredZone {
  const zone = state.zones.get(name ?? "");
  if (zone === undefined || evalZone(user, zone).role === undefined) throw notFound();
  return zone;
}

function requireViewAccess(
  user: StoredUser,
  zone: StoredZone,
  viewName: string,
  minRole: "viewer" | "editor",
): void {
  const ev = evalZone(user, zone);
  const vr = ev.viewRole(viewName);
  if (vr === null) {
    if (viewName === "") {
      throw new Failure(
        "view_access_denied",
        "Your account does not have access to the default view of this zone.",
      );
    }
    throw notFound();
  }
  if (minRole === "editor" && vr === "viewer") {
    throw new Failure("forbidden", "Your role in this zone only allows reading.");
  }
}

function requireCapability(user: StoredUser, zone: StoredZone, cap: CapabilityName): void {
  if (!evalZone(user, zone).capabilities[cap]) {
    throw new Failure("forbidden", "Your role in this zone does not allow this.");
  }
}

function requireManageZone(user: StoredUser, zone: StoredZone): void {
  if (user.administrator || isTenantAdminOf(user, zone.tenantId)) return;
  throw new Failure("forbidden", "Your role in this zone does not allow this.");
}

/** Refuses a change of an item that is not the one that was read. `current` is null without one. */
function requireMatch<T>(ctx: Context, current: T | null, versionOf: (item: T) => string): void {
  if (ctx.ifMatch === null && !ctx.ifNone) {
    throw new Failure("version_required", "Send the version you read in If-Match.");
  }
  if (ctx.ifNone ? current !== null : current === null || ctx.ifMatch !== `"${versionOf(current)}"`)
    throw new Failure("version_conflict", "It was changed after you read it.", { current });
}

const ownVersion = (item: { version: string }) => item.version;

function paginate<T>(items: T[], ctx: Context): Page<T> {
  if (scenario.get().responses === "empty") return { items: [], next_cursor: null };
  const start = Number(ctx.query.get("cursor") ?? "0");
  const end = start + pageSize;
  return {
    items: items.slice(start, end),
    next_cursor: end < items.length ? String(end) : null,
  };
}

const maxAllItemsDefault = 10_000;

function parsePageSizeParam(
  name: string,
  text: string,
  maxLimit: number,
  allowAll: boolean,
): { value: number; isAll: boolean } {
  if (allowAll && text === "all") return { value: 0, isAll: true };
  if (!/^[1-9]\d{0,3}$/.test(text)) {
    throw new Failure(
      "malformed_request",
      allowAll
        ? `${name} must be from 1 to ${String(maxLimit)} or all.`
        : `${name} must be from 1 to ${String(maxLimit)}.`,
    );
  }
  const n = Number(text);
  if (n < 1 || n > maxLimit) {
    throw new Failure(
      "malformed_request",
      allowAll
        ? `${name} must be from 1 to ${String(maxLimit)} or all.`
        : `${name} must be from 1 to ${String(maxLimit)}.`,
    );
  }
  return { value: n, isAll: false };
}

function paginateExtended<T>(
  items: T[],
  ctx: Context,
  options: {
    defaultLimit?: number;
    maxLimit?: number;
    allowAll?: boolean;
    maxAllItems?: number;
  } = {},
): Page<T> {
  const defaultLimit = options.defaultLimit ?? pageSize;
  const maxLimit = options.maxLimit ?? 1000;
  const allowAll = options.allowAll ?? true;
  const maxAll = options.maxAllItems ?? maxAllItemsDefault;

  const hasPage = ctx.query.has("page");
  const hasPerPage = ctx.query.has("per_page");
  const hasCursor = ctx.query.has("cursor");
  const hasLimit = ctx.query.has("limit");

  if (hasPage && hasCursor) {
    throw new Failure("malformed_request", "page and cursor cannot be used together.");
  }

  let pageNum = 1;
  if (hasPage) {
    const rawPage = ctx.query.get("page") ?? "";
    if (!/^[1-9]\d{0,6}$/.test(rawPage) || Number(rawPage) > 1_000_000) {
      throw new Failure("malformed_request", "page must be from 1 to 1000000.");
    }
    pageNum = Number(rawPage);
  }

  const limitParsed = hasLimit
    ? parsePageSizeParam("limit", ctx.query.get("limit") ?? "", maxLimit, allowAll)
    : undefined;
  const perPageParsed = hasPerPage
    ? parsePageSizeParam("per_page", ctx.query.get("per_page") ?? "", maxLimit, allowAll)
    : undefined;

  if (
    limitParsed !== undefined &&
    perPageParsed !== undefined &&
    (limitParsed.isAll !== perPageParsed.isAll || limitParsed.value !== perPageParsed.value)
  ) {
    throw new Failure("malformed_request", "limit and per_page cannot disagree.");
  }

  const effective = perPageParsed ?? limitParsed ?? { value: defaultLimit, isAll: false };
  if (effective.isAll && hasCursor) {
    throw new Failure("malformed_request", "cursor cannot be used when limit or per_page is all.");
  }
  if (effective.isAll && hasPage && pageNum > 1) {
    throw new Failure("malformed_request", "page must be 1 when limit or per_page is all.");
  }

  if (scenario.get().responses === "empty") {
    return {
      items: [],
      next_cursor: null,
      total_count: 0,
      page: pageNum,
      per_page: effective.isAll ? 0 : effective.value,
      total_pages: 0,
      truncated: false,
    };
  }

  const totalCount = items.length;
  if (effective.isAll) {
    const slice = items.slice(0, maxAll);
    return {
      items: slice,
      next_cursor: null,
      total_count: totalCount,
      page: 1,
      per_page: slice.length,
      total_pages: totalCount > 0 ? 1 : 0,
      truncated: totalCount > maxAll,
    };
  }

  const limit = effective.value;
  const numbered = hasPage || (hasPerPage && !hasCursor);
  if (numbered) {
    const totalPages = totalCount === 0 ? 0 : Math.ceil(totalCount / limit);
    const offset = (pageNum - 1) * limit;
    const slice = offset < totalCount ? items.slice(offset, offset + limit) : [];
    const end = offset + slice.length;
    return {
      items: slice,
      next_cursor: slice.length > 0 && end < totalCount ? String(end) : null,
      total_count: totalCount,
      page: pageNum,
      per_page: limit,
      total_pages: totalPages,
      truncated: false,
    };
  }

  const start = hasCursor ? Number(ctx.query.get("cursor") ?? "0") : 0;
  if (!Number.isInteger(start) || start < 0) {
    throw new Failure("invalid_cursor", "The cursor is not of this list. Read it from the start.");
  }
  const end = start + limit;
  const slice = items.slice(start, end);
  return {
    items: slice,
    next_cursor: end < totalCount ? String(end) : null,
    total_count: totalCount,
    ...(!hasCursor
      ? {
          page: 1,
          per_page: limit,
          total_pages: totalCount === 0 ? 0 : Math.ceil(totalCount / limit),
        }
      : {}),
    truncated: false,
  };
}

function audit(user: StoredUser, action: string, target: string, detail: string | null = null) {
  state.audit.unshift({
    id: nextVersion(state),
    time: isoAt(0),
    account: user.username,
    ip: "192.0.2.200",
    origin: "web" satisfies Origin,
    action,
    target,
    detail,
  });
}

const byWeb = (user: StoredUser): BatchInfo => ({
  time: isoAt(0),
  author: user.username,
  origin: "web",
  server: "ns1",
});

function account(user: StoredUser, includeMeSummary = false): Account {
  const { username, email, administrator, must_change_password } = user;
  if (!includeMeSummary) {
    return { username, email, administrator, must_change_password };
  }
  let groupCount = 0;
  for (const g of state.recordGroups.values()) {
    if (groupRoleOf(user, g) !== null) groupCount += 1;
  }
  return {
    username,
    email,
    administrator,
    must_change_password,
    tenants: userTenantsOf(user),
    accessible_group_count: groupCount,
    policy: { ...state.policy },
  };
}

function publicUser(user: StoredUser): User {
  const { active, created_at, last_sign_in_at, version } = user;
  return {
    ...account(user),
    tenants: userTenantsOf(user),
    active,
    created_at,
    last_sign_in_at,
    version,
  };
}

function viewZone(user: StoredUser, zone: StoredZone): Zone {
  advance(zone);
  const ev = evalZone(user, zone);
  const hasDefault = ev.defaultViewRole !== null;
  let rrsetCount = zone.sets.size;
  let inactiveCount = [...zone.sets.values()].filter((s) => !viewSet(zone, s).active).length;
  let stale: string[] = [];
  let recordGroups: string[] = [];
  let groupWarnings: GroupCompositionWarning[] = [];
  let generateRuleCount = 0;
  let generateWarnings: GenerateWarning[] = [];
  if (!hasDefault) {
    rrsetCount = 0;
    inactiveCount = 0;
    for (const vn of ev.accessibleViews) {
      const v = zone.views.get(vn);
      if (v === undefined) continue;
      rrsetCount += v.sets.size;
      inactiveCount += [...v.sets.values()].filter((s) => !viewSetIn(v.sets, s).active).length;
    }
  } else {
    stale = [...zone.sets.values()]
      .filter(
        (s) =>
          s.type === "TXT" &&
          s.name.split(".")[0] === "_acme-challenge" &&
          Date.now() - Date.parse(s.updated_at) > day,
      )
      .map((s) => s.name);
    recordGroups = zone.recordGroups.filter((g) => canSeeGroup(user, g));
    if (zone.kind === "primary" && zone.aliasOf === null) {
      const composed = composeTarget(zone, undefined, undefined, true, (g) => canSeeGroup(user, g));
      groupWarnings = composed.warnings;
    }
    if (zone.kind === "primary") {
      const collected = collectZoneGenerateRules(zone, "");
      generateRuleCount = collected.length;
      generateWarnings = computeGenerateWarnings(zone, "", collected, user);
    }
  }
  const defaultCert = state.zoneCerts.get(zoneCertStorageKey(zone.name, "default"));
  const dns01Enabled = Boolean(
    defaultCert &&
    (defaultCert.dns01_enabled || (defaultCert.enabled && defaultCert.mode === "acme")),
  );
  return {
    name: zone.name,
    kind: zone.kind,
    role: ev.role ?? "viewer",
    rrset_count: rrsetCount,
    inactive_rrset_count: inactiveCount,
    serial: Math.floor(Date.parse(zone.updated_at) / 1000),
    updated_at: zone.updated_at,
    dnssec: zone.dnssec.state,
    query_log: zone.queryLog,
    ecs_enabled: zone.ecsEnabled,
    disabled: zone.disabled,
    alias_of: hasDefault ? zone.aliasOf : null,
    template: hasDefault ? zone.template : null,
    auto_ptr: hasDefault ? zone.autoPtr : null,
    confine_to_zone: zone.confineToZone,
    report_channel: hasDefault ? zone.reportChannel : null,
    stale_challenges: stale,
    content_version: zone.content,
    version: zone.version,
    tenant_id: zone.tenantId,
    default_view_role: ev.defaultViewRole,
    accessible_views: ev.accessibleViews,
    capabilities: ev.capabilities,
    dns01_enabled: dns01Enabled,
    certificate_status: defaultCert ? defaultCert.status : null,
    ...(hasDefault && zone.transfer !== null ? { transfer: structuredClone(zone.transfer) } : {}),
    ...(recordGroups.length > 0 ? { record_groups: recordGroups } : {}),
    ...(groupWarnings.length > 0 ? { group_warnings: groupWarnings } : {}),
    ...(hasDefault && generateRuleCount > 0 ? { generate_rule_count: generateRuleCount } : {}),
    ...(hasDefault && generateWarnings.length > 0 ? { generate_warnings: generateWarnings } : {}),
  };
}

function viewRRsetIn(zone: StoredZone, sets: Map<string, StoredSet>, name: string, type: string) {
  const set = sets.get(setKey(name, type));
  if (set === undefined) return null;
  const view = viewSetIn(sets, set);
  if (type !== "SOA" || sets !== zone.sets) return view;
  // The serial is the time of the newest version of the zone (specs/007).
  const serial = String(Math.floor(Date.parse(zone.updated_at) / 1000));
  return {
    ...view,
    records: view.records.map((r) => r.split(" ").with(2, serial).join(" ")),
  };
}

const validViewName = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const validGroupName = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const maxViewsPerZone = 32;
const maxGroupsPerTarget = 32;
const maxViewNetworks = 1000;
const maxViewCountries = 256;

const nameSuffixTypes = new Set(["CNAME", "MX", "SRV", "NS", "PTR", "DNAME"]);

function expandGroupRecord(type: string, recordText: string, zoneName: string): string {
  // Handle escaped placeholders first via sentinel tokens.
  let out = recordText
    .replaceAll("\\{{zone_fqdn}}", "\u0000ZF\u0000")
    .replaceAll("\\{{zone}}", "\u0000Z\u0000")
    .replaceAll("{{zone_fqdn}}", `${zoneName}.`)
    .replaceAll("{{zone}}", zoneName)
    .replaceAll("\u0000ZF\u0000", "{{zone_fqdn}}")
    .replaceAll("\u0000Z\u0000", "{{zone}}");
  if (nameSuffixTypes.has(type)) {
    const parts = out.trim().split(/\s+/);
    const last = parts.at(-1);
    if (last !== undefined && last !== "." && !last.endsWith(".")) {
      parts[parts.length - 1] = last === "@" ? `${zoneName}.` : `${last}.${zoneName}.`;
      out = parts.join(" ");
    }
  }
  return out;
}

interface ComposedTarget {
  entries: RRset[];
  warnings: GroupCompositionWarning[];
}

function composeTarget(
  zone: StoredZone,
  view: StoredView | undefined,
  overrideGroup?: { name: string; sets: Map<string, StoredGroupSet> },
  includeDefaultView = true,
  canSeeGroupFn: (groupName: string) => boolean = () => true,
): ComposedTarget {
  const entries: RRset[] = [];
  const warnings: GroupCompositionWarning[] = [];
  const winning = new Map<string, RRset>();
  const blocked = new Set<string>();
  const cnameOwners = new Set<string>();
  const nonCnameOwners = new Set<string>();

  const addDirectLayer = (sets: Map<string, StoredSet>, sourceSets: Map<string, StoredSet>) => {
    const ordered = [...sets.values()].sort(
      (a, b) => compareNames(a.name, b.name) || order(a.type) - order(b.type),
    );
    for (const s of ordered) {
      const rendered = viewRRsetIn(zone, sourceSets, s.name, s.type);
      if (!rendered?.active) continue;
      const key = setKey(rendered.name, rendered.type);
      if (rendered.disabled) {
        entries.push({ ...rendered, origin: "direct" });
        if (rendered.override_groups) blocked.add(key);
        continue;
      }
      if (winning.has(key)) {
        entries.push({ ...rendered, editable: false, origin: "direct", overridden: true });
        continue;
      }
      const entry: RRset = { ...rendered, origin: "direct" };
      winning.set(key, entry);
      entries.push(entry);
      if (rendered.override_groups) blocked.add(key);
      if (rendered.type === "CNAME") cnameOwners.add(rendered.name);
      else nonCnameOwners.add(rendered.name);
    }
  };

  const addGroupLayer = (groupName: string) => {
    const g = state.recordGroups.get(groupName);
    if (g?.disabled !== false) return;
    const gSets = overrideGroup?.name === groupName ? overrideGroup.sets : g.sets;
    const ordered = [...gSets.values()].sort(
      (a, b) => compareNames(a.name, b.name) || order(a.type) - order(b.type),
    );
    for (const gs of ordered) {
      const viewG = viewGroupSetIn(gSets, gs);
      if (!viewG.active || viewG.disabled) continue;
      if (gs.name === "@" && gs.type === "SOA") continue;
      const key = setKey(gs.name, gs.type);
      const expandedRecords = gs.value.records.map((r) => expandGroupRecord(gs.type, r, zone.name));
      const baseEntry: RRset = {
        name: gs.name,
        type: gs.type,
        ttl: gs.value.ttl,
        records: expandedRecords,
        active: true,
        editable: false,
        merge: gs.merge,
        origin: "group",
        source_group: groupName,
        ...(gs.meta?.comment ? { comment: gs.meta.comment } : {}),
        ...(gs.meta?.expires_at ? { expires_at: gs.meta.expires_at } : {}),
        ...(gs.meta?.auto_hints ? { auto_hints: true } : {}),
        ...(gs.meta?.weights && gs.meta.weights.length > 0 ? { weights: gs.meta.weights } : {}),
        inactive_reason: null,
        version: gs.version,
        updated_at: gs.updated_at,
        updated_by: gs.updated_by,
        superseded_by: [],
        supersedes: [],
      };
      if (gs.type === "CNAME" && nonCnameOwners.has(gs.name)) {
        warnings.push({
          code: "cname_conflict_suppressed",
          owner: gs.name,
          type: gs.type,
          source_group: groupName,
          message: `CNAME at ${gs.name} from group ${groupName} suppressed because other record types exist at this name.`,
        });
        continue;
      }
      if (gs.type !== "CNAME" && cnameOwners.has(gs.name)) {
        warnings.push({
          code: "shadowed_by_cname",
          owner: gs.name,
          type: gs.type,
          source_group: groupName,
          message: `${gs.type} at ${gs.name} from group ${groupName} shadowed by a higher-precedence CNAME.`,
        });
        continue;
      }
      const existing = winning.get(key);
      if (existing !== undefined) {
        if (gs.merge && !blocked.has(key) && gs.type !== "CNAME" && gs.type !== "DNAME") {
          const dedup = [...new Set([...existing.records, ...expandedRecords])];
          existing.records = dedup;
          const prevFrom =
            existing.merged_from ??
            (existing.origin === "group" && existing.source_group !== undefined
              ? [existing.source_group]
              : []);
          existing.merged_from = [...new Set([...prevFrom, groupName])];
          existing.merge = true;
        } else {
          entries.push({ ...baseEntry, overridden: true });
        }
        continue;
      }
      if (blocked.has(key)) {
        entries.push({ ...baseEntry, overridden: true });
        continue;
      }
      winning.set(key, baseEntry);
      entries.push(baseEntry);
      if (gs.type === "CNAME") cnameOwners.add(gs.name);
      else nonCnameOwners.add(gs.name);
    }
  };

  if (view !== undefined) {
    addDirectLayer(view.sets, view.sets);
    for (const g of view.recordGroups) {
      if (canSeeGroupFn(g)) addGroupLayer(g);
    }
  }
  if (includeDefaultView) {
    addDirectLayer(zone.sets, zone.sets);
    for (const g of zone.recordGroups) {
      if (canSeeGroupFn(g)) addGroupLayer(g);
    }

    // Legacy template zone fallback.
    if (zone.template !== null) {
      const tpl = state.zones.get(zone.template);
      if (tpl?.kind === "primary" && !tpl.disabled) {
        for (const s of tpl.sets.values()) {
          if (s.name === "@" && (s.type === "SOA" || s.type === "NS")) continue;
          const rendered = viewSet(tpl, s);
          if (!rendered.active || rendered.disabled) continue;
          const key = setKey(s.name, s.type);
          const tplEntry: RRset = {
            ...rendered,
            editable: false,
            origin: "template",
          };
          if (winning.has(key) || blocked.has(key)) {
            entries.push({ ...tplEntry, overridden: true });
          } else {
            winning.set(key, tplEntry);
            entries.push(tplEntry);
          }
        }
      }
    }
  }

  // Append inactive direct sets from target.
  const targetDirect = view !== undefined ? view.sets : zone.sets;
  for (const s of targetDirect.values()) {
    const rendered = viewRRsetIn(zone, targetDirect, s.name, s.type);
    if (rendered !== null && !rendered.active) {
      entries.push({ ...rendered, origin: "direct" });
    }
  }

  entries.sort(
    (a, b) =>
      compareNames(a.name, b.name) ||
      order(a.type) - order(b.type) ||
      Number(Boolean(a.overridden)) - Number(Boolean(b.overridden)),
  );
  return { entries, warnings };
}

function validateRecordGroupList(
  user: StoredUser,
  raw: string[] | null | undefined,
  field = "record_groups",
): string[] {
  if (raw === null || raw === undefined) return [];
  if (raw.length > maxGroupsPerTarget) {
    const detail = `At most ${String(maxGroupsPerTarget)} record groups can be attached.`;
    throw new Failure("too_many_record_groups", detail, { errors: [finding(field, detail)] });
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (const [i, item] of raw.entries()) {
    if (!validGroupName.test(item)) {
      throw invalid(
        field,
        "Must start with a lowercase letter or digit and contain only lowercase letters, digits, hyphens and underscores.",
        i,
      );
    }
    if (seen.has(item)) {
      const detail = `Duplicate record group "${item}" in ${field}.`;
      throw new Failure("duplicate_record_group", detail, { errors: [finding(field, detail, i)] });
    }
    if (!canSeeGroup(user, item)) throw notFound();
    seen.add(item);
    out.push(item);
  }
  return out;
}

function formatStoredView(user: StoredUser, zone: StoredZone, view: StoredView): View {
  const ev = evalZone(user, zone);
  const composed = composeTarget(zone, view, undefined, ev.defaultViewRole !== null, (g) =>
    canSeeGroup(user, g),
  );
  const visibleGroups = view.recordGroups.filter((g) => canSeeGroup(user, g));
  const vRole = ev.viewRole(view.name);
  const collectedGen = zone.kind === "primary" ? collectZoneGenerateRules(zone, view.name) : [];
  const genWarns =
    zone.kind === "primary" ? computeGenerateWarnings(zone, view.name, collectedGen, user) : [];
  return {
    name: view.name,
    priority: view.priority,
    networks: [...view.networks],
    countries: [...view.countries],
    private: view.private,
    sets: view.sets.size,
    inactive: [...view.sets.values()].filter((s) => !viewSetIn(view.sets, s).active).length,
    ...(visibleGroups.length > 0 ? { record_groups: visibleGroups } : {}),
    ...(composed.warnings.length > 0 ? { group_warnings: composed.warnings } : {}),
    ...(collectedGen.length > 0 ? { generate_rule_count: collectedGen.length } : {}),
    ...(genWarns.length > 0 ? { generate_warnings: genWarns } : {}),
    ...(vRole !== null ? { role: vRole } : {}),
    version: view.version,
  };
}

function targetView(
  ctx: Context,
  user: StoredUser,
  zone: StoredZone,
  minRole: "viewer" | "editor" = "viewer",
): { view?: StoredView; sets: Map<string, StoredSet>; viewName: string } {
  if (!ctx.query.has("view")) {
    requireViewAccess(user, zone, "", minRole);
    return { sets: zone.sets, viewName: "" };
  }
  const name = ctx.query.get("view") ?? "";
  if (name === "default" || !validViewName.test(name)) {
    throw new Failure(
      "malformed_request",
      "The parameter view must be a valid named view identifier.",
    );
  }
  requireViewAccess(user, zone, name, minRole);
  const found = zone.views.get(name);
  if (found === undefined) throw notFound();
  return { view: found, sets: found.sets, viewName: found.name };
}

function validateViewInput(body: { priority: number; networks?: string[]; countries?: string[] }): {
  priority: number;
  networks: string[];
  countries: string[];
} {
  const findings: Finding[] = [];
  if (!Number.isInteger(body.priority) || body.priority < 1 || body.priority > 10000) {
    findings.push(finding("priority", "Must be a whole number from 1 to 10000."));
  }
  const beforeConds = findings.length;
  const rawNets = body.networks ?? [];
  const networks: string[] = [];
  if (rawNets.length > maxViewNetworks) {
    findings.push(
      finding("networks", `Must be a list of at most ${String(maxViewNetworks)} items.`),
    );
  } else {
    for (const [i, item] of rawNets.entries()) {
      const normalized = canonicalCidr(item);
      if (normalized === undefined) {
        findings.push(finding("networks", "Must be a valid IPv4 or IPv6 CIDR prefix.", i));
      } else {
        networks.push(normalized);
      }
    }
  }
  const rawCountries = body.countries ?? [];
  const countries: string[] = [];
  if (rawCountries.length > maxViewCountries) {
    findings.push(
      finding("countries", `Must be a list of at most ${String(maxViewCountries)} items.`),
    );
  } else {
    for (const [i, item] of rawCountries.entries()) {
      if (!/^[A-Za-z]{2}$/.test(item)) {
        findings.push(finding("countries", "Must be an ISO 3166-1 alpha-2 country code.", i));
      } else {
        countries.push(item.toUpperCase());
      }
    }
  }
  if (findings.length === beforeConds && networks.length === 0 && countries.length === 0) {
    findings.push(finding("networks", "At least one network or country is required."));
  }
  if (findings.length > 0) {
    throw new Failure("invalid_request", findings[0]?.detail ?? "Invalid view.", {
      errors: findings,
    });
  }
  return {
    priority: body.priority,
    networks: [...new Set(networks)].sort(),
    countries: [...new Set(countries)].sort(),
  };
}

function views(ctx: Context, user: StoredUser, zone: StoredZone, viewName?: string) {
  const ev = evalZone(user, zone);
  if (viewName === undefined) {
    if (ctx.method === "GET") {
      if (scenario.get().responses === "empty") return { items: [] } satisfies ViewList;
      const items = [...zone.views.values()]
        .filter((v) => ev.viewRole(v.name) !== null)
        .sort((a, b) => a.priority - b.priority || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
        .map((v) => formatStoredView(user, zone, v));
      return { items } satisfies ViewList;
    }
    requireCapability(user, zone, "manage_views");
    const body = ctx.body as NewView;
    if (body.name === "default") {
      throw invalid("name", "The name default is reserved for the default view.");
    }
    if (!validViewName.test(body.name)) {
      throw invalid(
        "name",
        "Must start with a lowercase letter or digit and contain only lowercase letters, digits, hyphens and underscores.",
      );
    }
    const validated = validateViewInput(body);
    const recordGroups =
      body.record_groups !== undefined ? validateRecordGroupList(user, body.record_groups) : [];
    if (recordGroups.length > 0) requireCapability(user, zone, "manage_groups_binding");
    if (zone.views.has(body.name)) {
      const detail = "This zone already has a view with this name.";
      throw new Failure("name_in_use", detail, { errors: [finding("name", detail)] });
    }
    if (zone.views.size >= maxViewsPerZone) {
      const detail = `A zone can have at most ${String(maxViewsPerZone)} named views.`;
      throw new Failure("limit_reached", detail, { errors: [finding(null, detail)] });
    }
    if (!user.administrator && zone.tenantId !== null) {
      const t = state.tenants.get(zone.tenantId);
      if (
        t !== undefined &&
        t.quotas.max_views_per_zone > 0 &&
        zone.views.size + 1 > t.quotas.max_views_per_zone
      ) {
        throw new Failure("quota_exceeded", "Tenant max_views_per_zone quota exceeded.");
      }
    }
    const createdView: StoredView = {
      name: body.name,
      ...validated,
      private: body.private ?? false,
      recordGroups,
      version: nextVersion(state),
      sets: new Map(),
      generateRules: new Map(),
    };
    zone.views.set(createdView.name, createdView);
    audit(
      user,
      "view.create",
      `${zone.name}/${createdView.name}`,
      `priority=${String(createdView.priority)} networks=${String(createdView.networks.length)} countries=${String(createdView.countries.length)}`,
    );
    return withTag(formatStoredView(user, zone, createdView), 201);
  }
  if (viewName === "default" || !validViewName.test(viewName)) throw notFound();
  if (ev.viewRole(viewName) === null) throw notFound();
  const existing = zone.views.get(viewName);
  if (existing === undefined) throw notFound();
  if (ctx.method === "GET") return withTag(formatStoredView(user, zone, existing));
  requireCapability(user, zone, "manage_views");
  requireMatch(ctx, formatStoredView(user, zone, existing), ownVersion);
  if (ctx.method === "DELETE") {
    zone.views.delete(existing.name);
    audit(user, "view.delete", `${zone.name}/${existing.name}`, null);
    return nothing;
  }
  const body = ctx.body as ViewUpdate;
  const validated = validateViewInput(body);
  if ("record_groups" in body) {
    requireCapability(user, zone, "manage_groups_binding");
    existing.recordGroups = validateRecordGroupList(user, body.record_groups);
  }
  existing.priority = validated.priority;
  existing.networks = validated.networks;
  existing.countries = validated.countries;
  existing.private = body.private ?? false;
  existing.version = nextVersion(state);
  audit(
    user,
    "view.update",
    `${zone.name}/${existing.name}`,
    `priority=${String(existing.priority)} networks=${String(existing.networks.length)} countries=${String(existing.countries.length)}`,
  );
  return withTag(formatStoredView(user, zone, existing));
}

const maxGenerateRules = 128;
const maxGenerateSafeInt = 9007199254740991;
const maxGenerateXfrExpand = 4096;
const validGenerateId = /^[0-9A-Za-z_-]{1,64}$/;
const generateSanitizedPairedMsg =
  "Paired synthesis is suspended because the target zone or view is unavailable.";

function isReverseZoneName(zoneName: string): boolean {
  const low = zoneName.toLowerCase().replace(/\.$/, "");
  return (
    low === "in-addr.arpa" ||
    low.endsWith(".in-addr.arpa") ||
    low === "ip6.arpa" ||
    low.endsWith(".ip6.arpa")
  );
}

function reverseNameOfIP(addr: string): { name: string; version: 4 | 6 } | undefined {
  const v4 = parseIPv4(addr.trim());
  if (v4 !== undefined) {
    return { name: `${[...v4].reverse().join(".")}.in-addr.arpa`, version: 4 };
  }
  const v6 = parseIPv6(addr.trim());
  if (v6 !== undefined) {
    const nibbles: string[] = [];
    for (let i = 15; i >= 0; i--) {
      const b = v6[i] ?? 0;
      nibbles.push((b & 0xf).toString(16), ((b >> 4) & 0xf).toString(16));
    }
    return { name: `${nibbles.join(".")}.ip6.arpa`, version: 6 };
  }
  return undefined;
}

function parseReverseHostIPMock(fqdn: string): { ip: string; version: 4 | 6 } | undefined {
  const low = fqdn.toLowerCase().replace(/\.$/, "");
  if (low.endsWith(".in-addr.arpa")) {
    const parts = low.slice(0, -".in-addr.arpa".length).split(".");
    if (parts.length !== 4) return undefined;
    const nums = parts.map((p) => (/^(0|[1-9]\d{0,2})$/.test(p) ? Number(p) : 256));
    if (nums.some((n) => n > 255)) return undefined;
    return { ip: [...nums].reverse().join("."), version: 4 };
  }
  if (low.endsWith(".ip6.arpa")) {
    const parts = low.slice(0, -".ip6.arpa".length).split(".");
    if (parts.length !== 32 || parts.some((p) => !/^[0-9a-f]$/.test(p))) return undefined;
    const bytes: number[] = [];
    for (let i = 0; i < 16; i++) {
      const hi = parseInt(parts[31 - 2 * i] ?? "0", 16);
      const lo = parseInt(parts[30 - 2 * i] ?? "0", 16);
      bytes.push((hi << 4) | lo);
    }
    return { ip: formatIPBytes("AAAA", bytes), version: 6 };
  }
  return undefined;
}

function expandGenerateTemplate(tpl: string, val: number): string {
  const sentinel = "\u0000DOLLAR\u0000";
  let out = tpl.replaceAll("$$", sentinel);
  out = out.replace(/\$\{([+-]?\d+)(?:,(\d+)(?:,([doxXnN]))?)?\}/g, (_m, off, w, base) => {
    const n = val + Number(off ?? "0");
    if (n < 0) return "0";
    const width = Number(w ?? "0");
    const b = typeof base === "string" ? base : "d";
    if (b === "o") return n.toString(8).padStart(width, "0");
    if (b === "x") return n.toString(16).padStart(width, "0");
    if (b === "X") return n.toString(16).toUpperCase().padStart(width, "0");
    if (b === "n" || b === "N") {
      const rawHex = n.toString(16).padStart(Math.max(1, width), "0");
      const chars: string[] = [];
      for (let i = rawHex.length - 1; i >= 0; i--) {
        chars.push(rawHex.charAt(i));
      }
      const rev = chars.join(".");
      return b === "N" ? rev.toUpperCase() : rev;
    }
    return String(n).padStart(width, "0");
  });
  out = out.replaceAll("$", String(val));
  return out.replaceAll(sentinel, "$");
}

interface CidrBigInt {
  version: 4 | 6;
  network: bigint;
  bits: number;
  prefix: number;
  count: bigint;
}

function parseCidrBlockBigInt(cidr: string): CidrBigInt | undefined {
  const [addr = "", lenStr, extra] = cidr.trim().split("/");
  if (lenStr === undefined || extra !== undefined || !/^(0|[1-9]\d{0,2})$/.test(lenStr)) {
    return undefined;
  }
  const v4 = parseIPv4(addr);
  const bytes = v4 ?? parseIPv6(addr);
  if (bytes === undefined) return undefined;
  const version: 4 | 6 = v4 ? 4 : 6;
  const bits = version === 4 ? 32 : 128;
  const prefix = Number(lenStr);
  if (prefix < 0 || prefix > bits) return undefined;
  let num = 0n;
  for (const b of bytes) num = (num << 8n) | BigInt(b);
  const hostBits = BigInt(bits - prefix);
  const network = hostBits === 0n ? num : (num >> hostBits) << hostBits;
  const count = 1n << hostBits;
  return { version, network, bits, prefix, count };
}

function bigIntToBytes(val: bigint, len: number): number[] {
  const out = new Array<number>(len).fill(0);
  let cur = val;
  for (let i = len - 1; i >= 0; i--) {
    out[i] = Number(cur & 0xffn);
    cur >>= 8n;
  }
  return out;
}

function formatBigIntIP(version: 4 | 6, val: bigint): string {
  const bytes = bigIntToBytes(val, version === 4 ? 4 : 16);
  return version === 4 ? bytes.join(".") : formatIPBytes("AAAA", bytes);
}

function expandCidrHostname(
  tpl: string,
  version: 4 | 6,
  ipVal: bigint,
  sep: string,
  zoneName: string,
): string {
  const s = sep === "" ? "-" : sep;
  const bytes = bigIntToBytes(ipVal, version === 4 ? 4 : 16);
  const ipStr = version === 4 ? bytes.join(".") : formatIPBytes("AAAA", bytes);
  const ipHex = bytes.map((b) => b.toString(16).padStart(2, "0")).join("");
  const ipDash =
    version === 4
      ? bytes.join(s)
      : Array.from({ length: 8 }, (_, i) =>
          (((bytes[i * 2] ?? 0) << 8) | (bytes[i * 2 + 1] ?? 0)).toString(16).padStart(4, "0"),
        ).join(s);
  let host = tpl
    .replaceAll("{ip-dash}", ipDash)
    .replaceAll("{ip-hex}", ipHex)
    .replaceAll("{ip}", ipStr.replaceAll(".", s).replaceAll(":", s));
  if (version === 4) {
    host = host
      .replaceAll("{oct1}", String(bytes[0] ?? 0))
      .replaceAll("{oct2}", String(bytes[1] ?? 0))
      .replaceAll("{oct3}", String(bytes[2] ?? 0))
      .replaceAll("{oct4}", String(bytes[3] ?? 0));
  }
  const trimmed = host.trim().toLowerCase();
  if (trimmed.endsWith(".")) return trimmed;
  return `${trimmed}.${zoneName}.`;
}

function rangeCountOfRule(rule: StoredGenerateRule): { count: number; exact: boolean } {
  if (rule.mode === "cidr") {
    const blk = parseCidrBlockBigInt(rule.cidr);
    if (blk === undefined) return { count: 0, exact: true };
    if (blk.count > BigInt(maxGenerateSafeInt)) {
      return { count: maxGenerateSafeInt, exact: false };
    }
    return { count: Number(blk.count), exact: true };
  }
  if (rule.stop < rule.start) return { count: 0, exact: true };
  const step = Math.max(1, rule.step);
  const count = Math.floor((rule.stop - rule.start) / step) + 1;
  if (count > maxGenerateSafeInt) return { count: maxGenerateSafeInt, exact: false };
  return { count, exact: true };
}

function formatGenerateDirective(rule: StoredGenerateRule): string {
  if (rule.mode === "cidr") {
    return `; $GENERATE-CIDR ${rule.cidr} ${String(rule.ttl)} IN ${rule.type} ${rule.template}`;
  }
  const rangePart =
    rule.step > 1
      ? `${String(rule.start)}-${String(rule.stop)}/${String(rule.step)}`
      : `${String(rule.start)}-${String(rule.stop)}`;
  return `$GENERATE ${rangePart} ${rule.lhs} ${String(rule.ttl)} IN ${rule.type} ${rule.rhs}`;
}

function normalizeRdataFqdn(type: string, val: string, zoneName: string): string {
  if (!nameSuffixTypes.has(type)) return val;
  const trimmed = val.trim();
  if (trimmed === "." || trimmed.endsWith(".")) return trimmed.toLowerCase();
  return trimmed === "@" ? `${zoneName}.` : `${trimmed.toLowerCase()}.${zoneName}.`;
}

function synthesizeEntryAt(
  rule: StoredGenerateRule,
  zoneName: string,
  index: bigint,
): { name: string; type: string; ttl: number; records: string[] } {
  if (rule.mode === "cidr") {
    const blk = parseCidrBlockBigInt(rule.cidr);
    if (blk === undefined) {
      return { name: `${zoneName}.`, type: rule.type, ttl: rule.ttl, records: [] };
    }
    const ipVal = blk.network + index;
    const ipStr = formatBigIntIP(blk.version, ipVal);
    const host = expandCidrHostname(rule.template, blk.version, ipVal, rule.separator, zoneName);
    if (rule.type === "PTR") {
      const rev = reverseNameOfIP(ipStr);
      return {
        name: `${rev?.name ?? zoneName}.`,
        type: "PTR",
        ttl: rule.ttl,
        records: [host],
      };
    }
    return { name: host, type: rule.type, ttl: rule.ttl, records: [ipStr] };
  }
  const iter = rule.start + Number(index) * Math.max(1, rule.step);
  const lhsExp = expandGenerateTemplate(rule.lhs, iter);
  const rhsExp = normalizeRdataFqdn(rule.type, expandGenerateTemplate(rule.rhs, iter), zoneName);
  const name = absolute(lhsExp, zoneName);
  return { name, type: rule.type, ttl: rule.ttl, records: [rhsExp] };
}

function pairedEntryOf(
  primaryEntry: { name: string; type: string; ttl: number; records: string[] },
  linkedZone: string,
): { name: string; type: string; ttl: number; records: string[] } | undefined {
  const firstRec = primaryEntry.records[0];
  if (firstRec === undefined) return undefined;
  if (primaryEntry.type === "PTR") {
    const parsed = parseReverseHostIPMock(primaryEntry.name);
    if (parsed === undefined) return undefined;
    const targetFqdn = firstRec.toLowerCase().endsWith(".")
      ? firstRec.toLowerCase()
      : `${firstRec.toLowerCase()}.${linkedZone}.`;
    return {
      name: targetFqdn,
      type: parsed.version === 4 ? "A" : "AAAA",
      ttl: primaryEntry.ttl,
      records: [parsed.ip],
    };
  }
  if (primaryEntry.type === "A" || primaryEntry.type === "AAAA") {
    const rev = reverseNameOfIP(firstRec);
    if (rev === undefined) return undefined;
    return {
      name: `${rev.name}.`,
      type: "PTR",
      ttl: primaryEntry.ttl,
      records: [primaryEntry.name],
    };
  }
  return undefined;
}

function buildRuleSamples(
  rule: StoredGenerateRule,
  zoneName: string,
  linkedZone: string | null,
): { samples: GenerateSampleRecord[]; pairedSamples: GenerateSampleRecord[] } {
  let total: bigint;
  if (rule.mode === "cidr") {
    total = parseCidrBlockBigInt(rule.cidr)?.count ?? 0n;
  } else {
    const rc = rangeCountOfRule(rule);
    total = BigInt(rc.count);
  }
  const samples: GenerateSampleRecord[] = [];
  const pairedSamples: GenerateSampleRecord[] = [];
  if (total <= 0n) return { samples, pairedSamples };
  const firstCount = total < 5n ? total : 5n;
  for (let i = 0n; i < firstCount; i++) {
    const entry = synthesizeEntryAt(rule, zoneName, i);
    samples.push({ position: "first", ...entry });
    if (rule.linked_pair && linkedZone !== null) {
      const pe = pairedEntryOf(entry, linkedZone);
      if (pe !== undefined) pairedSamples.push({ position: "first", ...pe });
    }
  }
  const tailStart = total - 5n > firstCount ? total - 5n : firstCount;
  for (let i = tailStart; i < total; i++) {
    const entry = synthesizeEntryAt(rule, zoneName, i);
    samples.push({ position: "last", ...entry });
    if (rule.linked_pair && linkedZone !== null) {
      const pe = pairedEntryOf(entry, linkedZone);
      if (pe !== undefined) pairedSamples.push({ position: "last", ...pe });
    }
  }
  return { samples, pairedSamples };
}

interface CollectedGenerateEntry {
  rule: StoredGenerateRule;
  inheritedPair: boolean;
}

function collectZoneGenerateRules(zone: StoredZone, viewName: string): CollectedGenerateEntry[] {
  const ownMap = viewName === "" ? zone.generateRules : zone.views.get(viewName)?.generateRules;
  const own: CollectedGenerateEntry[] = ownMap
    ? [...ownMap.values()]
        .sort((a, b) => a.priority - b.priority || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
        .map((rule) => ({ rule, inheritedPair: false }))
    : [];
  const inherited: CollectedGenerateEntry[] = [];
  if (zone.kind === "primary" && !zone.disabled) {
    for (const other of state.zones.values()) {
      if (other.name === zone.name || other.kind !== "primary" || other.disabled) continue;
      const scan = (rules: Map<string, StoredGenerateRule>) => {
        for (const r of rules.values()) {
          if (
            !r.disabled &&
            r.linked_pair &&
            r.linked_zone === zone.name &&
            (r.linked_view ?? "") === viewName
          ) {
            inherited.push({ rule: r, inheritedPair: true });
          }
        }
      };
      scan(other.generateRules);
      for (const v of other.views.values()) scan(v.generateRules);
    }
    inherited.sort(
      (a, b) =>
        a.rule.priority - b.rule.priority ||
        (a.rule.id < b.rule.id ? -1 : a.rule.id > b.rule.id ? 1 : 0),
    );
  }
  return [...own, ...inherited];
}

function canReadZoneView(user: StoredUser, zoneName: string | null, viewName: string): boolean {
  if (zoneName === null || zoneName === "") return false;
  const z = state.zones.get(zoneName);
  if (z === undefined) return false;
  return evalZone(user, z).viewRole(viewName) !== null;
}

function ruleTargetAvailable(rule: StoredGenerateRule): { ok: boolean; reason?: string } {
  if (!rule.linked_pair) return { ok: true };
  if (rule.linked_zone === null || rule.linked_zone === "") {
    return { ok: false, reason: "Paired target zone is not configured." };
  }
  const target = state.zones.get(rule.linked_zone);
  if (target === undefined) {
    return { ok: false, reason: `Paired target zone ${rule.linked_zone} does not exist.` };
  }
  if (target.kind !== "primary") {
    return { ok: false, reason: `Paired target zone ${rule.linked_zone} is ${target.kind}.` };
  }
  if (target.disabled) {
    return { ok: false, reason: `Paired target zone ${rule.linked_zone} is disabled.` };
  }
  if (rule.linked_view !== null && rule.linked_view !== "" && !target.views.has(rule.linked_view)) {
    return {
      ok: false,
      reason: `Paired target view ${rule.linked_view} on ${rule.linked_zone} does not exist.`,
    };
  }
  return { ok: true };
}

function formatGenerateRuleResp(
  rule: StoredGenerateRule,
  inheritedPair: boolean,
  targetZone: string,
  targetView: string,
  user: StoredUser,
): GenerateRule {
  const canReadSource = inheritedPair ? canReadZoneView(user, rule.zone, rule.view) : true;
  const canReadTarget =
    !inheritedPair && rule.linked_pair
      ? canReadZoneView(user, rule.linked_zone, rule.linked_view ?? "")
      : true;
  const avail = inheritedPair ? { ok: true } : ruleTargetAvailable(rule);
  const status: GenerateRuleStatus = rule.disabled
    ? "disabled"
    : !avail.ok
      ? "suspended"
      : "active";
  let warning: string | null = !avail.ok ? (avail.reason ?? generateSanitizedPairedMsg) : null;
  if (!inheritedPair && rule.linked_pair && !canReadTarget && warning !== null) {
    warning = generateSanitizedPairedMsg;
  }
  const rc = rangeCountOfRule(rule);
  const effectiveType = inheritedPair
    ? rule.type === "PTR"
      ? rule.zone.endsWith("ip6.arpa")
        ? "AAAA"
        : "A"
      : "PTR"
    : rule.type;
  const id =
    inheritedPair && !canReadSource
      ? `paired-${fakeHex(`${targetZone}:${targetView}:${rule.zone}:${rule.id}`, 12)}`
      : rule.id;
  return {
    id,
    zone: targetZone,
    view: targetView === "" ? null : targetView,
    priority: rule.priority,
    disabled: rule.disabled,
    comment: inheritedPair && !canReadSource ? null : rule.comment === "" ? null : rule.comment,
    mode: rule.mode,
    ...(rule.mode === "range"
      ? {
          start: rule.start,
          stop: rule.stop,
          step: rule.step,
          lhs: rule.lhs,
          rhs: rule.rhs,
        }
      : {
          cidr: rule.cidr,
          template: rule.template,
          separator: rule.separator === "" ? "-" : rule.separator,
        }),
    directive: formatGenerateDirective(rule),
    ttl: rule.ttl,
    type: effectiveType,
    linked_pair: rule.linked_pair,
    linked_zone: inheritedPair
      ? canReadSource
        ? rule.zone
        : null
      : rule.linked_pair
        ? rule.linked_zone
        : null,
    linked_view: inheritedPair
      ? canReadSource
        ? rule.view === ""
          ? null
          : rule.view
        : null
      : rule.linked_pair
        ? rule.linked_view
        : null,
    suppress_paired_override: rule.suppress_paired_override,
    override_mode: rule.override_mode,
    expand_in_xfr: rule.expand_in_xfr,
    inherited_pair: inheritedPair,
    source_zone: inheritedPair ? (canReadSource ? rule.zone : null) : null,
    source_view: inheritedPair
      ? canReadSource
        ? rule.view === ""
          ? null
          : rule.view
        : null
      : null,
    status,
    warning,
    range_count: rc.count,
    range_exact: rc.exact,
    version: inheritedPair && !canReadSource ? null : rule.version,
  };
}

function computeGenerateWarnings(
  zone: StoredZone,
  viewName: string,
  collected: CollectedGenerateEntry[],
  user: StoredUser,
): GenerateWarning[] {
  const activeRules = collected.filter((c) => !c.rule.disabled);
  const hasAutoPtr = viewName === "" && Boolean(zone.autoPtr?.enabled);
  const warnings: GenerateWarning[] = [];
  if (activeRules.length === 0 && !hasAutoPtr) return warnings;

  if (zone.dnssec.state !== "unsigned") {
    if (zone.dnssec.keys.some((k) => k.algorithm === 8 || k.algorithm === 10)) {
      warnings.push({
        code: "generate_dnssec_rsa",
        rule_id: null,
        message:
          "Zone combines dynamic synthesis ($GENERATE / Auto-PTR) with an RSA DNSSEC key; ECDSAP256SHA256 (13) or ED25519 (15) is recommended for on-the-fly signing performance.",
      });
    }
    if (zone.dnssec.denial === "nsec3") {
      warnings.push({
        code: "generate_dnssec_nsec3_white_lies",
        rule_id: null,
        message:
          "Zone is configured with NSEC3 and active dynamic synthesis ($GENERATE / Auto-PTR); on-the-fly RFC 4470 minimally covering NSEC is active while dynamic rules are present.",
      });
    }
  }
  const hasTransfer = (zone.transfer?.allow_transfer?.length ?? 0) > 0;
  for (const { rule, inheritedPair } of activeRules) {
    const canSrc = !inheritedPair || canReadZoneView(user, rule.zone, rule.view);
    if (!inheritedPair && rule.linked_pair) {
      const avail = ruleTargetAvailable(rule);
      if (!avail.ok) {
        const canTarget = canReadZoneView(user, rule.linked_zone, rule.linked_view ?? "");
        warnings.push({
          code: "generate_paired_target_unavailable",
          rule_id: rule.id,
          message: canTarget
            ? (avail.reason ?? generateSanitizedPairedMsg)
            : generateSanitizedPairedMsg,
        });
      }
    }
    if (hasTransfer) {
      const rc = rangeCountOfRule(rule);
      if (rule.expand_in_xfr && (!rc.exact || rc.count > maxGenerateXfrExpand)) {
        warnings.push({
          code: "generate_xfr_expand_limit",
          rule_id: canSrc ? rule.id : null,
          message: canSrc
            ? `$GENERATE rule has expand_in_xfr enabled, but its range exceeds the AXFR expansion limit (${String(maxGenerateXfrExpand)} records).`
            : "A $GENERATE rule has expand_in_xfr enabled, but its range exceeds the AXFR expansion limit.",
        });
      } else if (!rule.expand_in_xfr) {
        warnings.push({
          code: "generate_xfr_not_expanded",
          rule_id: canSrc ? rule.id : null,
          message:
            "Zone has allow_transfer enabled, but a $GENERATE rule is not expanded in AXFR/IXFR transfers (expand_in_xfr is false).",
        });
      }
    }
  }
  return warnings;
}

function parseGenerateDirectiveMock(
  rawLine: string,
  zoneName: string,
  viewName: string,
): StoredGenerateRule {
  const [noComment = "", commentPart = ""] = rawLine.split(";", 2);
  const parts = noComment.trim().split(/\s+/);
  if (parts.length < 5 || parts[0]?.toUpperCase() !== "$GENERATE") {
    throw invalid(
      "directive",
      "Must start with $GENERATE start-stop[/step] lhs [ttl] [IN] type rhs.",
    );
  }
  const rangeMatch = /^(\d+)-(\d+)(?:\/(\d+))?$/.exec(parts[1] ?? "");
  if (rangeMatch === null) {
    throw invalid("directive", "Invalid range; expected start-stop or start-stop/step.");
  }
  const start = Number(rangeMatch[1]);
  const stop = Number(rangeMatch[2]);
  const step = rangeMatch[3] === undefined ? 1 : Number(rangeMatch[3]);
  if (stop < start || step < 1) {
    throw invalid("directive", "Range stop must be >= start and step must be >= 1.");
  }
  const lhs = parts[2] ?? "";
  let idx = 3;
  let ttl = 3600;
  if (/^\d+$/.test(parts[idx] ?? "")) {
    ttl = Number(parts[idx]);
    idx += 1;
  }
  if ((parts[idx] ?? "").toUpperCase() === "IN") {
    idx += 1;
  }
  const typeRaw = parts[idx];
  const rhs = parts
    .slice(idx + 1)
    .join(" ")
    .trim();
  if (typeRaw === undefined || rhs === "") {
    throw invalid("directive", "Missing record type or RDATA template in $GENERATE directive.");
  }
  const type = canonicalType(typeRaw);
  if (!/^[A-Z][A-Z0-9-]*$/.test(type)) {
    throw invalid("directive", "Must be a valid DNS record type.");
  }
  const lowC = commentPart.toLowerCase();
  const cIdx = lowC.indexOf("comment:");
  const comment = cIdx >= 0 ? commentPart.slice(cIdx + "comment:".length).trim() : "";
  return {
    id: "preview",
    zone: zoneName,
    view: viewName,
    priority: 0,
    disabled: false,
    comment,
    mode: "range",
    start,
    stop,
    step,
    lhs,
    ttl,
    type,
    rhs,
    cidr: "",
    template: "",
    separator: "-",
    linked_pair: false,
    linked_zone: null,
    linked_view: null,
    suppress_paired_override: true,
    override_mode: "rrtype",
    expand_in_xfr: false,
    version: "v0",
  };
}

function inferLinkedZoneMock(
  rule: StoredGenerateRule,
  zoneName: string,
  user: StoredUser,
  requireEditor: boolean,
): string | null {
  const first = synthesizeEntryAt(rule, zoneName, 0n);
  const candidates = [...state.zones.values()].filter((z) => {
    if (z.name === zoneName || z.kind !== "primary" || z.disabled) return false;
    const ev = evalZone(user, z);
    const vRole = ev.viewRole(rule.linked_view ?? "");
    if (vRole === null) return false;
    if (requireEditor && (vRole === "viewer" || !ev.capabilities.manage_generate)) return false;
    if (rule.linked_view !== null && rule.linked_view !== "" && !z.views.has(rule.linked_view)) {
      return false;
    }
    return true;
  });
  if (rule.type === "PTR") {
    const target = (first.records[0] ?? "").toLowerCase().replace(/\.$/, "");
    const matching = candidates
      .filter((z) => target === z.name || target.endsWith(`.${z.name}`))
      .sort((a, b) => b.name.length - a.name.length);
    return matching[0]?.name ?? null;
  }
  if (rule.type === "A" || rule.type === "AAAA") {
    const rev = reverseNameOfIP(first.records[0] ?? "");
    if (rev === undefined) return null;
    const matching = candidates
      .filter((z) => rev.name === z.name || rev.name.endsWith(`.${z.name}`))
      .sort((a, b) => b.name.length - a.name.length);
    return matching[0]?.name ?? null;
  }
  return null;
}

function parseGenerateRuleInputMock(
  body: GenerateRuleInput,
  zone: StoredZone,
  viewName: string,
  user: StoredUser,
  options: { allowViewDryRun: boolean; requireEditorLinked: boolean },
): { rule: StoredGenerateRule; view: string; dryRun: boolean } {
  let effectiveView = viewName;
  if (body.view !== undefined && body.view !== null && body.view !== "") {
    if (!options.allowViewDryRun) throw invalid("view", "Is not accepted here.");
    if (!validViewName.test(body.view)) {
      throw invalid("view", "Must be a valid named view identifier.");
    }
    if (viewName !== "" && body.view !== viewName) {
      throw invalid("view", "Must match the view query parameter.");
    }
    effectiveView = body.view;
  }
  const dryRun = body.dry_run === true;
  if (body.dry_run !== undefined && !options.allowViewDryRun) {
    throw invalid("dry_run", "Only applies when creating a rule.");
  }

  const priority = body.priority ?? 0;
  if (!Number.isInteger(priority) || priority < -1000000 || priority > 1000000) {
    throw invalid("priority", "Must be a whole number from -1000000 to 1000000.");
  }
  const disabled = body.disabled ?? false;
  const comment = body.comment ?? "";
  const linkedPair = body.linked_pair ?? false;
  const linkedView =
    body.linked_view !== undefined && body.linked_view !== null && body.linked_view !== ""
      ? body.linked_view
      : null;
  if (linkedView !== null && !validViewName.test(linkedView)) {
    throw invalid("linked_view", "Must be a valid named view identifier.");
  }
  const suppressPaired = body.suppress_paired_override ?? true;
  const overrideModeRaw: string = body.override_mode ?? "rrtype";
  if (overrideModeRaw !== "rrtype" && overrideModeRaw !== "owner") {
    throw invalid("override_mode", 'Must be "rrtype" or "owner".');
  }
  const overrideMode: GenerateOverrideMode = overrideModeRaw;
  const expandInXfr = body.expand_in_xfr ?? false;

  let rule: StoredGenerateRule;
  if (body.directive !== undefined) {
    if (body.mode === "cidr") {
      throw invalid("mode", 'Cannot be "cidr" when directive is provided.');
    }
    if (
      body.start !== undefined ||
      body.stop !== undefined ||
      body.step !== undefined ||
      body.lhs !== undefined ||
      body.rhs !== undefined ||
      body.ttl !== undefined ||
      body.type !== undefined ||
      body.cidr !== undefined ||
      body.template !== undefined ||
      body.separator !== undefined
    ) {
      throw invalid("directive", "Cannot be combined with structured fields.");
    }
    rule = parseGenerateDirectiveMock(body.directive, zone.name, effectiveView);
  } else {
    const mode: GenerateMode =
      body.mode ?? (body.cidr !== undefined || body.template !== undefined ? "cidr" : "range");
    const type = canonicalType(body.type ?? "");
    if (type === "" || !/^[A-Z][A-Z0-9-]*$/.test(type)) {
      throw invalid("type", "Must be a valid DNS record type.");
    }
    const ttl = body.ttl ?? 3600;
    if (!Number.isInteger(ttl) || ttl < 0 || ttl > 2147483647) {
      throw invalid("ttl", "Must be a whole number from 0 to 2147483647.");
    }
    if (mode === "cidr") {
      const cidrRaw = (body.cidr ?? "").trim();
      const blk = parseCidrBlockBigInt(cidrRaw);
      if (blk === undefined) {
        throw invalid("cidr", "Must be a valid IPv4 or IPv6 CIDR prefix.");
      }
      const tpl = (body.template ?? "").trim();
      if (tpl === "") throw invalid("template", "Must not be empty.");
      if (type !== "PTR" && type !== "A" && type !== "AAAA") {
        throw invalid("type", "CIDR mode supports PTR, A, or AAAA records.");
      }
      rule = {
        id: "preview",
        zone: zone.name,
        view: effectiveView,
        priority,
        disabled,
        comment,
        mode: "cidr",
        start: 0,
        stop: 0,
        step: 1,
        lhs: "",
        ttl,
        type,
        rhs: "",
        cidr: canonicalCidr(cidrRaw) ?? cidrRaw,
        template: tpl,
        separator: body.separator === undefined || body.separator === "" ? "-" : body.separator,
        linked_pair: linkedPair,
        linked_zone: null,
        linked_view: linkedPair ? linkedView : null,
        suppress_paired_override: suppressPaired,
        override_mode: overrideMode,
        expand_in_xfr: expandInXfr,
        version: "v0",
      };
    } else {
      const start = body.start;
      const stop = body.stop;
      const step = body.step ?? 1;
      if (start === undefined || !Number.isInteger(start) || start < 0) {
        throw invalid("start", "Must be a non-negative integer.");
      }
      if (stop === undefined || !Number.isInteger(stop) || stop < start) {
        throw invalid("stop", "Must be an integer greater than or equal to start.");
      }
      if (!Number.isInteger(step) || step < 1) {
        throw invalid("step", "Must be at least 1.");
      }
      const lhs = (body.lhs ?? "").trim();
      if (lhs === "") throw invalid("lhs", "Must not be empty.");
      const rhs = (body.rhs ?? "").trim();
      if (rhs === "") throw invalid("rhs", "Must not be empty.");
      rule = {
        id: "preview",
        zone: zone.name,
        view: effectiveView,
        priority,
        disabled,
        comment,
        mode: "range",
        start,
        stop,
        step,
        lhs,
        ttl,
        type,
        rhs,
        cidr: "",
        template: "",
        separator: "-",
        linked_pair: linkedPair,
        linked_zone: null,
        linked_view: linkedPair ? linkedView : null,
        suppress_paired_override: suppressPaired,
        override_mode: overrideMode,
        expand_in_xfr: expandInXfr,
        version: "v0",
      };
    }
  }
  rule.priority = priority;
  rule.disabled = disabled;
  if (body.comment !== undefined) rule.comment = comment;
  rule.linked_pair = linkedPair;
  rule.linked_view = linkedPair ? linkedView : null;
  rule.suppress_paired_override = suppressPaired;
  rule.override_mode = overrideMode;
  rule.expand_in_xfr = expandInXfr;

  if (linkedPair) {
    if (rule.type !== "PTR" && rule.type !== "A" && rule.type !== "AAAA") {
      throw invalid("linked_pair", "Linked pair is only supported for PTR, A, and AAAA rules.");
    }
    const rawLz = body.linked_zone?.trim().toLowerCase().replace(/\.$/, "") ?? "";
    if (rawLz !== "") {
      if (rawLz === zone.name) {
        throw invalid("linked_zone", "Linked zone cannot be the same as the source zone.");
      }
      const lz = state.zones.get(rawLz);
      if (lz === undefined) throw notFound();
      const ev = evalZone(user, lz);
      const vRole = ev.viewRole(linkedView ?? "");
      if (vRole === null) throw notFound();
      if (options.requireEditorLinked) {
        if (vRole === "viewer" || !ev.capabilities.manage_generate) {
          throw new Failure(
            "forbidden",
            "Editor and manage_generate access required on linked zone.",
          );
        }
      }
      if (lz.kind !== "primary" || lz.disabled) {
        throw invalid("linked_zone", "Linked zone must be an active primary zone.");
      }
      if (linkedView !== null && !lz.views.has(linkedView)) throw notFound();
      rule.linked_zone = rawLz;
    } else {
      const inferred = inferLinkedZoneMock(rule, zone.name, user, options.requireEditorLinked);
      if (inferred === null) {
        throw invalid("linked_zone", "Could not infer complementary primary zone for linked_pair.");
      }
      rule.linked_zone = inferred;
    }
  }
  return { rule, view: effectiveView, dryRun };
}

function matchRangeRuleToQname(
  rule: StoredGenerateRule,
  inheritedPair: boolean,
  qnameNoDot: string,
  targetZone: string,
):
  | { entry: { name: string; type: string; ttl: number; records: string[] }; index: bigint }
  | undefined {
  const rc = rangeCountOfRule(rule);
  if (rc.count === 0) return undefined;
  // Fast extraction: try extracting iterator from digits or hex in qname, plus check small scan fallback.
  const wantFqdn = `${qnameNoDot.toLowerCase()}.`;
  const checkIndex = (idx: number) => {
    if (idx < 0 || idx >= rc.count) return undefined;
    const primary = synthesizeEntryAt(rule, rule.zone, BigInt(idx));
    if (!inheritedPair) {
      if (primary.name.toLowerCase() === wantFqdn) return { entry: primary, index: BigInt(idx) };
      return undefined;
    }
    const paired = pairedEntryOf(primary, targetZone);
    if (paired?.name.toLowerCase() === wantFqdn) {
      return { entry: paired, index: BigInt(idx) };
    }
    return undefined;
  };

  // Extract numeric candidates from qname labels to support huge ranges in O(1).
  const nums = new Set<number>();
  for (const m of qnameNoDot.matchAll(/\d+/g)) {
    const val = Number(m[0]);
    if (
      val >= rule.start &&
      val <= rule.stop &&
      (val - rule.start) % Math.max(1, rule.step) === 0
    ) {
      nums.add((val - rule.start) / Math.max(1, rule.step));
    }
  }
  for (const m of qnameNoDot.matchAll(/[0-9a-f]{2,8}/gi)) {
    const val = parseInt(m[0], 16);
    if (
      val >= rule.start &&
      val <= rule.stop &&
      (val - rule.start) % Math.max(1, rule.step) === 0
    ) {
      nums.add((val - rule.start) / Math.max(1, rule.step));
    }
  }
  for (const idx of nums) {
    const hit = checkIndex(idx);
    if (hit !== undefined) return hit;
  }
  const limit = Math.min(rc.count, 512);
  for (let i = 0; i < limit; i++) {
    const hit = checkIndex(i);
    if (hit !== undefined) return hit;
  }
  return undefined;
}

function matchCidrRuleToQname(
  rule: StoredGenerateRule,
  inheritedPair: boolean,
  qnameNoDot: string,
  targetZone: string,
):
  | { entry: { name: string; type: string; ttl: number; records: string[] }; index: bigint }
  | undefined {
  const blk = parseCidrBlockBigInt(rule.cidr);
  if (blk === undefined) return undefined;
  const revInfo = parseReverseHostIPMock(qnameNoDot);
  if (revInfo?.version === blk.version) {
    const bytes = revInfo.version === 4 ? parseIPv4(revInfo.ip) : parseIPv6(revInfo.ip);
    if (bytes === undefined) return undefined;
    let val = 0n;
    for (const b of bytes) val = (val << 8n) | BigInt(b);
    if (val < blk.network || val >= blk.network + blk.count) return undefined;
    const idx = val - blk.network;
    const primary = synthesizeEntryAt(rule, rule.zone, idx);
    if (!inheritedPair) {
      if (primary.name.toLowerCase() === `${qnameNoDot.toLowerCase()}.`) {
        return { entry: primary, index: idx };
      }
      return undefined;
    }
    const paired = pairedEntryOf(primary, targetZone);
    if (paired?.name.toLowerCase() === `${qnameNoDot.toLowerCase()}.`) {
      return { entry: paired, index: idx };
    }
    return undefined;
  }
  // Forward match: try extracting IPv4 4-octet pattern or small CIDR scan.
  if (blk.version === 4) {
    const sep = rule.separator === "" ? "-" : rule.separator;
    const esc = sep.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const m = new RegExp(`(\\d{1,3})${esc}(\\d{1,3})${esc}(\\d{1,3})${esc}(\\d{1,3})`).exec(
      qnameNoDot,
    );
    if (m !== null) {
      const octs = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
      if (octs.every((o) => o >= 0 && o <= 255)) {
        let val = 0n;
        for (const o of octs) val = (val << 8n) | BigInt(o);
        if (val >= blk.network && val < blk.network + blk.count) {
          const idx = val - blk.network;
          const primary = synthesizeEntryAt(rule, rule.zone, idx);
          const candidate = inheritedPair ? pairedEntryOf(primary, targetZone) : primary;
          if (candidate?.name.toLowerCase() === `${qnameNoDot.toLowerCase()}.`) {
            return { entry: candidate, index: idx };
          }
        }
      }
    }
  }
  const limit = blk.count < 512n ? Number(blk.count) : 512;
  for (let i = 0; i < limit; i++) {
    const primary = synthesizeEntryAt(rule, rule.zone, BigInt(i));
    const candidate = inheritedPair ? pairedEntryOf(primary, targetZone) : primary;
    if (candidate?.name.toLowerCase() === `${qnameNoDot.toLowerCase()}.`) {
      return { entry: candidate, index: BigInt(i) };
    }
  }
  return undefined;
}

function matchGenerateRuleMock(
  rule: StoredGenerateRule,
  inheritedPair: boolean,
  qnameNoDot: string,
  targetZone: string,
) {
  return rule.mode === "cidr"
    ? matchCidrRuleToQname(rule, inheritedPair, qnameNoDot, targetZone)
    : matchRangeRuleToQname(rule, inheritedPair, qnameNoDot, targetZone);
}

function lookupExplicitSetsForQname(
  zone: StoredZone,
  viewName: string,
  qnameNoDot: string,
): StoredSet[] {
  const rel = relative(qnameNoDot, zone.name);
  if (rel === undefined) return [];
  const sets = viewName === "" ? zone.sets : (zone.views.get(viewName)?.sets ?? zone.sets);
  const found: StoredSet[] = [];
  for (const s of sets.values()) {
    if (
      s.name.toLowerCase() === rel.toLowerCase() &&
      !s.meta?.disabled &&
      viewSetIn(sets, s).active
    ) {
      found.push(s);
    }
  }
  if (found.length === 0 && viewName !== "") {
    for (const s of zone.sets.values()) {
      if (
        s.name.toLowerCase() === rel.toLowerCase() &&
        !s.meta?.disabled &&
        viewSetIn(zone.sets, s).active
      ) {
        found.push(s);
      }
    }
  }
  return found;
}

function isSuppressedByPairedOverrideMock(
  rule: StoredGenerateRule,
  inheritedPair: boolean,
  entry: { name: string; type: string; ttl: number; records: string[] },
  targetZone: string,
): boolean {
  if (!rule.suppress_paired_override || !rule.linked_pair) return false;
  const pairedZoneName = inheritedPair ? rule.zone : rule.linked_zone;
  const pairedViewName = inheritedPair ? rule.view : (rule.linked_view ?? "");
  if (pairedZoneName === null) return false;
  const pairedZone = state.zones.get(pairedZoneName);
  if (pairedZone === undefined) return false;
  const pairedEntry = pairedEntryOf(entry, pairedZoneName);
  if (pairedEntry === undefined) return false;
  const pairedQname = pairedEntry.name.replace(/\.$/, "");
  const explicit = lookupExplicitSetsForQname(pairedZone, pairedViewName, pairedQname);
  if (explicit.length === 0) return false;
  if (explicit.some((s) => s.type === "CNAME")) return true;
  if (rule.override_mode === "owner") return true;
  if (entry.type === "A" || entry.type === "AAAA") {
    const ptr = explicit.find((s) => s.type === "PTR");
    if (ptr === undefined) return false;
    return !ptr.value.records.some((r) => r.toLowerCase() === entry.name.toLowerCase());
  }
  if (entry.type === "PTR") {
    const wantIP = parseReverseHostIPMock(entry.name)?.ip;
    const compType = targetZone.endsWith("ip6.arpa") ? "AAAA" : "A";
    const addrSet = explicit.find((s) => s.type === compType);
    if (addrSet === undefined || wantIP === undefined) return false;
    return !addrSet.value.records.some((r) => r.toLowerCase() === wantIP.toLowerCase());
  }
  return false;
}

function evalPreviewSingleZone(
  zone: StoredZone,
  viewName: string,
  qnameNoDot: string,
  qtype: string,
  entries: CollectedGenerateEntry[],
  user: StoredUser,
  includePaired: boolean,
): GeneratePreviewResult {
  const effectiveType = qtype === "" || qtype === "ANY" ? null : qtype;
  const explicitSets = lookupExplicitSetsForQname(zone, viewName, qnameNoDot);
  const toPreviewRRset = (s: StoredSet): GeneratePreviewRRset => ({
    name: absolute(s.name, zone.name),
    type: s.type,
    ttl: s.value.ttl,
    records: [...s.value.records],
  });

  // Check matching dynamic rule (and paired override suppression).
  let matchedDyn:
    | {
        rule: StoredGenerateRule;
        inheritedPair: boolean;
        entry: { name: string; type: string; ttl: number; records: string[] };
      }
    | undefined;
  let suppressedDyn:
    | {
        rule: StoredGenerateRule;
        inheritedPair: boolean;
        entry: { name: string; type: string; ttl: number; records: string[] };
      }
    | undefined;
  for (const { rule, inheritedPair } of entries) {
    if (rule.disabled) continue;
    const hit = matchGenerateRuleMock(rule, inheritedPair, qnameNoDot, zone.name);
    if (hit === undefined) continue;
    if (isSuppressedByPairedOverrideMock(rule, inheritedPair, hit.entry, zone.name)) {
      suppressedDyn ??= { rule, inheritedPair, entry: hit.entry };
      continue;
    }
    matchedDyn ??= { rule, inheritedPair, entry: hit.entry };
  }

  // Legacy Auto-PTR check.
  let autoPtrEntry: { name: string; type: string; ttl: number; records: string[] } | undefined;
  if (zone.autoPtr?.enabled && isReverseZoneName(zone.name)) {
    const rev = parseReverseHostIPMock(qnameNoDot);
    if (rev !== undefined) {
      const sep = zone.autoPtr.separator ?? "-";
      const pref = zone.autoPtr.prefix ?? "";
      const suf = (zone.autoPtr.suffix ?? zone.name).replace(/\.$/, "");
      const body = rev.ip.replaceAll(".", sep).replaceAll(":", sep);
      autoPtrEntry = {
        name: `${qnameNoDot}.`,
        type: "PTR",
        ttl: zone.autoPtr.ttl ?? 3600,
        records: [`${pref}${body}.${suf}.`],
      };
    }
  }

  const buildPaired = (
    target:
      | {
          rule: StoredGenerateRule;
          inheritedPair: boolean;
          entry: { name: string; type: string; ttl: number; records: string[] };
        }
      | undefined,
  ): GeneratePairedPreview | null => {
    if (!includePaired || !target?.rule.linked_pair) return null;
    const pairedZoneName = target.inheritedPair ? target.rule.zone : target.rule.linked_zone;
    const pairedViewName = target.inheritedPair
      ? target.rule.view
      : (target.rule.linked_view ?? "");
    if (pairedZoneName === null || !canReadZoneView(user, pairedZoneName, pairedViewName)) {
      return null;
    }
    const pairedZone = state.zones.get(pairedZoneName);
    if (pairedZone === undefined) return null;
    const pe = pairedEntryOf(target.entry, pairedZoneName);
    if (pe === undefined) return null;
    const pairedQname = pe.name.replace(/\.$/, "");
    const pairedCollected = collectZoneGenerateRules(pairedZone, pairedViewName);
    const sub = evalPreviewSingleZone(
      pairedZone,
      pairedViewName,
      pairedQname,
      pe.type,
      pairedCollected,
      user,
      false,
    );
    return {
      zone: pairedZoneName,
      view: pairedViewName === "" ? null : pairedViewName,
      qname: pairedQname,
      type: sub.type ?? pe.type,
      source: sub.source,
      nodata: sub.nodata,
      rrsets: sub.rrsets,
      override_active: sub.override_active,
    };
  };

  const pairedTarget = matchedDyn ?? suppressedDyn;
  const visibleMatchedId = (
    m: { rule: StoredGenerateRule; inheritedPair: boolean } | undefined,
  ): string | null => {
    if (m === undefined) return null;
    if (m.inheritedPair && !canReadZoneView(user, m.rule.zone, m.rule.view)) return null;
    return m.rule.id;
  };

  // Layer 1: Explicit tree.
  if (explicitSets.length > 0) {
    const cname = explicitSets.find((s) => s.type === "CNAME");
    if (cname !== undefined) {
      return {
        qname: qnameNoDot,
        type: effectiveType,
        source: "explicit",
        nodata: false,
        rrsets: [toPreviewRRset(cname)],
        matched_rule_id: null,
        inherited_pair: false,
        override_active: matchedDyn !== undefined || autoPtrEntry !== undefined,
        paired_override_suppressed: false,
        paired_preview: buildPaired(pairedTarget),
      };
    }
    if (effectiveType === null) {
      const rrsets = explicitSets.map(toPreviewRRset);
      const explicitTypes = new Set(explicitSets.map((s) => s.type));
      let overrideActive = false;
      let matchedRuleId: string | null = null;
      let inh = false;
      if (matchedDyn !== undefined) {
        if (matchedDyn.rule.override_mode === "owner" || explicitTypes.has(matchedDyn.entry.type)) {
          overrideActive = true;
        } else {
          rrsets.push(matchedDyn.entry);
          matchedRuleId = visibleMatchedId(matchedDyn);
          inh = matchedDyn.inheritedPair;
        }
      } else if (autoPtrEntry !== undefined && explicitTypes.has("PTR")) {
        overrideActive = true;
      }
      return {
        qname: qnameNoDot,
        type: null,
        source: "explicit",
        nodata: false,
        rrsets,
        matched_rule_id: matchedRuleId,
        inherited_pair: inh,
        override_active: overrideActive,
        paired_override_suppressed: suppressedDyn !== undefined && matchedDyn === undefined,
        paired_preview: buildPaired(pairedTarget),
      };
    }
    const exactSet = explicitSets.find((s) => s.type === effectiveType);
    if (exactSet !== undefined) {
      const overrideActive =
        (matchedDyn !== undefined &&
          (matchedDyn.rule.override_mode === "owner" || matchedDyn.entry.type === effectiveType)) ||
        (autoPtrEntry !== undefined && effectiveType === "PTR");
      return {
        qname: qnameNoDot,
        type: effectiveType,
        source: "explicit",
        nodata: false,
        rrsets: [toPreviewRRset(exactSet)],
        matched_rule_id: null,
        inherited_pair: false,
        override_active: overrideActive,
        paired_override_suppressed: false,
        paired_preview: buildPaired(pairedTarget),
      };
    }
    if (matchedDyn?.rule.override_mode === "owner") {
      return {
        qname: qnameNoDot,
        type: effectiveType,
        source: "explicit",
        nodata: true,
        rrsets: [],
        matched_rule_id: null,
        inherited_pair: false,
        override_active: true,
        paired_override_suppressed: false,
        paired_preview: buildPaired(pairedTarget),
      };
    }
  }

  // Layer 2: Active $GENERATE rules.
  if (matchedDyn !== undefined) {
    const typeMatches =
      effectiveType === null ||
      matchedDyn.entry.type === effectiveType ||
      matchedDyn.entry.type === "CNAME";
    return {
      qname: qnameNoDot,
      type: effectiveType ?? matchedDyn.entry.type,
      source: "generate",
      nodata: !typeMatches,
      rrsets: typeMatches ? [matchedDyn.entry] : [],
      matched_rule_id: visibleMatchedId(matchedDyn),
      inherited_pair: matchedDyn.inheritedPair,
      override_active: false,
      paired_override_suppressed: false,
      paired_preview: buildPaired(matchedDyn),
    };
  }

  // Layer 3: Legacy Auto-PTR.
  if (autoPtrEntry !== undefined) {
    const typeMatches = effectiveType === null || effectiveType === "PTR";
    return {
      qname: qnameNoDot,
      type: effectiveType ?? "PTR",
      source: "auto_ptr",
      nodata: !typeMatches,
      rrsets: typeMatches ? [autoPtrEntry] : [],
      matched_rule_id: null,
      inherited_pair: false,
      override_active: false,
      paired_override_suppressed: false,
      paired_preview: null,
    };
  }

  if (explicitSets.length > 0) {
    return {
      qname: qnameNoDot,
      type: effectiveType,
      source: "explicit",
      nodata: true,
      rrsets: [],
      matched_rule_id: null,
      inherited_pair: false,
      override_active: false,
      paired_override_suppressed: suppressedDyn !== undefined,
      paired_preview: buildPaired(pairedTarget),
    };
  }

  // Layer 4: Wildcard check (one-label parent wildcard like *.apps).
  const rel = relative(qnameNoDot, zone.name);
  if (rel !== undefined && rel !== "@") {
    const labels = rel.split(".");
    for (let i = 1; i <= labels.length; i++) {
      const wc = i === labels.length ? "*" : `*.${labels.slice(i).join(".")}`;
      const wcSets = lookupExplicitSetsForQname(zone, viewName, `${wc}.${zone.name}`);
      if (wcSets.length > 0) {
        const hit =
          effectiveType === null ? wcSets : wcSets.filter((s) => s.type === effectiveType);
        return {
          qname: qnameNoDot,
          type: effectiveType,
          source: "wildcard",
          nodata: hit.length === 0,
          rrsets: hit.map((s) => ({
            name: `${qnameNoDot}.`,
            type: s.type,
            ttl: s.value.ttl,
            records: [...s.value.records],
          })),
          matched_rule_id: null,
          inherited_pair: false,
          override_active: false,
          paired_override_suppressed: false,
          paired_preview: null,
        };
      }
    }
    // Check ENT against explicit records.
    const prefix = `${rel}.`;
    for (const s of zone.sets.values()) {
      if (s.name.endsWith(`.${rel}`) || s.name.startsWith(prefix)) {
        return {
          qname: qnameNoDot,
          type: effectiveType,
          source: "ent",
          nodata: true,
          rrsets: [],
          matched_rule_id: null,
          inherited_pair: false,
          override_active: false,
          paired_override_suppressed: false,
          paired_preview: null,
        };
      }
    }
  }

  // Layer 5: NXDOMAIN.
  return {
    qname: qnameNoDot,
    type: effectiveType,
    source: "nxdomain",
    nodata: false,
    rrsets: [],
    matched_rule_id: null,
    inherited_pair: false,
    override_active: false,
    paired_override_suppressed: suppressedDyn !== undefined,
    paired_preview: buildPaired(suppressedDyn),
  };
}

function generateRules(ctx: Context, user: StoredUser, zone: StoredZone, extra?: string) {
  if (extra === "preview") {
    if (ctx.method !== "POST") {
      throw new Failure("method_not_allowed", "Method not allowed.");
    }
    const body = ctx.body as GeneratePreviewRequest;
    const reqView = ctx.query.get("view") ?? body.view ?? "";
    if (reqView !== "" && (!validViewName.test(reqView) || !zone.views.has(reqView))) {
      throw notFound();
    }
    requireViewAccess(user, zone, reqView, "viewer");

    const collected = collectZoneGenerateRules(zone, reqView);
    let candMeta:
      | {
          count: number;
          exact: boolean;
          samples: GenerateSampleRecord[];
          pairedSamples: GenerateSampleRecord[];
          warnings: GenerateWarning[];
        }
      | undefined;
    if (body.candidate !== undefined) {
      const parsed = parseGenerateRuleInputMock(body.candidate, zone, reqView, user, {
        allowViewDryRun: false,
        requireEditorLinked: false,
      });
      const rc = rangeCountOfRule(parsed.rule);
      const { samples, pairedSamples } = buildRuleSamples(
        parsed.rule,
        zone.name,
        parsed.rule.linked_zone,
      );
      const candWarns = computeGenerateWarnings(
        zone,
        reqView,
        [{ rule: parsed.rule, inheritedPair: false }],
        user,
      );
      candMeta = {
        count: rc.count,
        exact: rc.exact,
        samples,
        pairedSamples,
        warnings: candWarns,
      };
      if (!parsed.rule.disabled) {
        collected.unshift({ rule: parsed.rule, inheritedPair: false });
      }
    }

    const qnameRaw = body.qname?.trim() ?? "";
    const ipRaw = body.ip?.trim() ?? "";
    const qtype = body.type ? canonicalType(body.type) : "";
    if (qnameRaw === "" && ipRaw === "" && body.candidate === undefined) {
      throw invalid("qname", "At least one of qname, ip, or candidate is required.");
    }
    if (qnameRaw === "" && ipRaw === "") {
      const emptyRes: GeneratePreviewResult = {
        qname: null,
        type: null,
        source: "nxdomain",
        nodata: false,
        rrsets: [],
        matched_rule_id: null,
        inherited_pair: false,
        override_active: false,
        paired_override_suppressed: false,
        paired_preview: null,
        ...(candMeta !== undefined
          ? {
              candidate_range_count: candMeta.count,
              candidate_range_exact: candMeta.exact,
              candidate_samples: candMeta.samples,
              candidate_paired_samples: candMeta.pairedSamples,
              candidate_warnings: candMeta.warnings,
            }
          : {}),
      };
      return emptyRes;
    }

    const isRev = isReverseZoneName(zone.name);
    let qnameNoDot: string;
    let resolvedType = qtype;
    if (ipRaw !== "") {
      const rev = reverseNameOfIP(ipRaw);
      if (rev === undefined) throw invalid("ip", "Must be a valid IPv4 or IPv6 address.");
      if (isRev) {
        if (rev.name !== zone.name && !rev.name.endsWith(`.${zone.name}`)) {
          throw invalid("ip", "IP address does not fall within this reverse zone.");
        }
        qnameNoDot = rev.name;
        if (resolvedType === "") resolvedType = "PTR";
      } else {
        if (resolvedType === "") resolvedType = rev.version === 4 ? "A" : "AAAA";
        if (qnameRaw !== "") {
          const rel = relative(qnameRaw, zone.name);
          if (rel === undefined) throw invalid("qname", "Must be inside this zone.");
          qnameNoDot = rel === "@" ? zone.name : `${rel}.${zone.name}`;
        } else {
          // Find forward owner matching IP in explicit records or $GENERATE rules.
          const wantType = resolvedType;
          let foundOwner: string | undefined;
          const sets = reqView === "" ? zone.sets : (zone.views.get(reqView)?.sets ?? zone.sets);
          for (const s of sets.values()) {
            if (
              s.type === wantType &&
              s.value.records.some((r) => r.toLowerCase() === ipRaw.toLowerCase())
            ) {
              foundOwner = s.name === "@" ? zone.name : `${s.name}.${zone.name}`;
              break;
            }
          }
          if (foundOwner === undefined) {
            for (const { rule, inheritedPair } of collected) {
              if (rule.disabled) continue;
              const matchType = inheritedPair
                ? rule.type === "PTR"
                  ? rule.zone.endsWith("ip6.arpa")
                    ? "AAAA"
                    : "A"
                  : "PTR"
                : rule.type;
              if (matchType !== wantType) continue;
              if (inheritedPair) {
                const hit = matchGenerateRuleMock(rule, false, rev.name, rule.zone);
                const firstTarget = hit?.entry.records[0];
                if (firstTarget !== undefined) {
                  foundOwner = firstTarget.replace(/\.$/, "").toLowerCase();
                  break;
                }
              } else {
                const rc = rangeCountOfRule(rule);
                const lim = Math.min(rc.count, 512);
                for (let i = 0; i < lim; i++) {
                  const e = synthesizeEntryAt(rule, zone.name, BigInt(i));
                  if (e.records[0]?.toLowerCase() === ipRaw.toLowerCase()) {
                    foundOwner = e.name.replace(/\.$/, "").toLowerCase();
                    break;
                  }
                }
                if (foundOwner !== undefined) break;
              }
            }
          }
          if (foundOwner === undefined) {
            const miss: GeneratePreviewResult = {
              qname: null,
              type: resolvedType,
              source: "nxdomain",
              nodata: false,
              rrsets: [],
              matched_rule_id: null,
              inherited_pair: false,
              override_active: false,
              paired_override_suppressed: false,
              paired_preview: null,
              ...(candMeta !== undefined
                ? {
                    candidate_range_count: candMeta.count,
                    candidate_range_exact: candMeta.exact,
                    candidate_samples: candMeta.samples,
                    candidate_paired_samples: candMeta.pairedSamples,
                    candidate_warnings: candMeta.warnings,
                  }
                : {}),
            };
            return miss;
          }
          qnameNoDot = foundOwner;
        }
      }
    } else {
      const rel = relative(qnameRaw, zone.name);
      if (rel === undefined) throw invalid("qname", "Must be inside this zone.");
      qnameNoDot = rel === "@" ? zone.name : `${rel}.${zone.name}`;
      if (resolvedType === "") resolvedType = isRev ? "PTR" : "ANY";
    }

    const res = evalPreviewSingleZone(
      zone,
      reqView,
      qnameNoDot,
      resolvedType,
      collected,
      user,
      true,
    );
    return {
      ...res,
      ...(candMeta !== undefined
        ? {
            candidate_range_count: candMeta.count,
            candidate_range_exact: candMeta.exact,
            candidate_samples: candMeta.samples,
            candidate_paired_samples: candMeta.pairedSamples,
            candidate_warnings: candMeta.warnings,
          }
        : {}),
    } satisfies GeneratePreviewResult;
  }

  if (extra === undefined) {
    if (ctx.method === "GET") {
      const { viewName } = targetView(ctx, user, zone, "viewer");
      if (scenario.get().responses === "empty") {
        return { items: [], warnings: [] } satisfies GenerateRuleList;
      }
      const collected = collectZoneGenerateRules(zone, viewName);
      const items = collected.map(({ rule, inheritedPair }) =>
        formatGenerateRuleResp(rule, inheritedPair, zone.name, viewName, user),
      );
      const warnings = computeGenerateWarnings(zone, viewName, collected, user);
      return { items, warnings } satisfies GenerateRuleList;
    }
    if (ctx.method !== "POST") {
      throw new Failure("method_not_allowed", "Method not allowed.");
    }
    if (zone.kind !== "primary") {
      throw new Failure("zone_read_only", "This zone is read-only and cannot be edited directly.");
    }
    const body = ctx.body as GenerateRuleInput;
    const qView = ctx.query.get("view") ?? "";
    const parsed = parseGenerateRuleInputMock(body, zone, qView, user, {
      allowViewDryRun: true,
      requireEditorLinked: true,
    });
    const viewName = parsed.view;
    if (viewName !== "" && !zone.views.has(viewName)) throw notFound();
    requireViewAccess(user, zone, viewName, "editor");
    requireCapability(user, zone, "manage_generate");

    const dryRun = ctx.query.get("dry_run") === "true" || parsed.dryRun;
    const ruleMap = viewName === "" ? zone.generateRules : zone.views.get(viewName)?.generateRules;
    if (ruleMap === undefined) throw notFound();
    if (ruleMap.size >= maxGenerateRules) {
      const detail = `A zone or view can have at most ${String(maxGenerateRules)} $GENERATE rules.`;
      throw new Failure("limit_reached", detail, { errors: [finding(null, detail)] });
    }
    const { samples, pairedSamples } = buildRuleSamples(
      parsed.rule,
      zone.name,
      parsed.rule.linked_zone,
    );
    if (dryRun) {
      const warnings = computeGenerateWarnings(
        zone,
        viewName,
        [{ rule: parsed.rule, inheritedPair: false }],
        user,
      );
      return {
        dry_run: true,
        rule: formatGenerateRuleResp(parsed.rule, false, zone.name, viewName, user),
        samples,
        paired_samples: pairedSamples,
        warnings,
      } satisfies GenerateRuleCreateResult;
    }
    const id = `gen-${nextVersion(state)}`;
    const version = nextVersion(state);
    const created: StoredGenerateRule = { ...parsed.rule, id, version };
    ruleMap.set(id, created);
    zone.version = record(state, zone, byWeb(user), [changeOf("zone", "changed")], viewName).id;
    const collected = collectZoneGenerateRules(zone, viewName);
    const warnings = computeGenerateWarnings(zone, viewName, collected, user);
    audit(
      user,
      "generate.create",
      viewName === "" ? zone.name : `${zone.name}/${viewName}`,
      `id=${id} mode=${created.mode} type=${created.type} linked_pair=${String(created.linked_pair)}`,
    );
    return {
      dry_run: false,
      rule: formatGenerateRuleResp(created, false, zone.name, viewName, user),
      samples,
      paired_samples: pairedSamples,
      warnings,
    } satisfies GenerateRuleCreateResult;
  }

  // PUT or DELETE /zones/{zone}/generate/{id}
  if (!validGenerateId.test(extra)) throw notFound();
  if (zone.kind !== "primary") {
    throw new Failure("zone_read_only", "This zone is read-only and cannot be edited directly.");
  }
  const qView = ctx.query.get("view") ?? "";
  if (ctx.method === "DELETE") {
    if (qView !== "" && (!validViewName.test(qView) || !zone.views.has(qView))) throw notFound();
    requireViewAccess(user, zone, qView, "editor");
    requireCapability(user, zone, "manage_generate");
    const ruleMap = qView === "" ? zone.generateRules : zone.views.get(qView)?.generateRules;
    const existing = ruleMap?.get(extra);
    if (existing === undefined || ruleMap === undefined) throw notFound();
    if (ctx.ifMatch !== null) {
      requireMatch(
        ctx,
        formatGenerateRuleResp(existing, false, zone.name, qView, user),
        (r) => r.version ?? "",
      );
    }
    ruleMap.delete(extra);
    zone.version = record(state, zone, byWeb(user), [changeOf("zone", "changed")], qView).id;
    audit(
      user,
      "generate.delete",
      qView === "" ? zone.name : `${zone.name}/${qView}`,
      `id=${extra}`,
    );
    return nothing;
  }
  if (ctx.method !== "PUT") {
    throw new Failure("method_not_allowed", "Method not allowed.");
  }
  const body = ctx.body as GenerateRuleInput;
  if (body.dry_run !== undefined) {
    throw invalid("dry_run", "Only applies when creating a rule.");
  }
  const parsed = parseGenerateRuleInputMock(body, zone, qView, user, {
    allowViewDryRun: true,
    requireEditorLinked: true,
  });
  const viewName = parsed.view;
  if (viewName !== "" && !zone.views.has(viewName)) throw notFound();
  requireViewAccess(user, zone, viewName, "editor");
  requireCapability(user, zone, "manage_generate");
  const ruleMap = viewName === "" ? zone.generateRules : zone.views.get(viewName)?.generateRules;
  const existing = ruleMap?.get(extra);
  if (existing === undefined || ruleMap === undefined) {
    if (ctx.ifMatch !== null) {
      throw new Failure("version_conflict", "It was changed after you read it.", { current: null });
    }
    throw notFound();
  }
  if (scenario.get().conflictNext) {
    scenario.set({ conflictNext: false });
    existing.priority += 1;
    existing.version = nextVersion(state);
  }
  requireMatch(
    ctx,
    formatGenerateRuleResp(existing, false, zone.name, viewName, user),
    (r) => r.version ?? "",
  );
  const updated: StoredGenerateRule = {
    ...parsed.rule,
    id: existing.id,
    version: nextVersion(state),
  };
  ruleMap.set(existing.id, updated);
  zone.version = record(state, zone, byWeb(user), [changeOf("zone", "changed")], viewName).id;
  audit(
    user,
    "generate.update",
    viewName === "" ? zone.name : `${zone.name}/${viewName}`,
    `id=${updated.id} mode=${updated.mode} type=${updated.type}`,
  );
  const resp = formatGenerateRuleResp(updated, false, zone.name, viewName, user);
  return new Answer(200, resp, { ETag: `"${updated.version}"` });
}

/** The cookie of the session. A browser does not let a page read or write it. */
const cookie = (value: string, seconds: number) => ({
  "Set-Cookie": `__Host-udns-session=${value}; Path=/; Max-Age=${String(seconds)}; HttpOnly; Secure; SameSite=Strict`,
});

function session(ctx: Context): Answer {
  if (ctx.method === "DELETE") {
    state.session = null;
    state.reauthenticatedUntil = null;
    return new Answer(204, undefined, cookie("", 0));
  }
  const { username, password } = ctx.body as Credentials;
  if (state.failures >= 5) {
    throw new Failure("too_many_attempts", "Too many failed attempts.", {}, 900);
  }
  const user = state.users.get(username.trim().toLowerCase());
  if (!user?.active || user.password !== password) {
    state.failures += 1;
    throw new Failure("invalid_credentials", "The user name or the password is wrong.");
  }
  state.failures = 0;
  state.session = user.username;
  state.reauthenticatedUntil = null;
  user.last_sign_in_at = isoAt(0);
  return new Answer(200, account(user), cookie("simulated", 86_400));
}

const noStoreHeaders = { "Cache-Control": "no-store", Pragma: "no-cache" };

function reauthenticateSession(ctx: Context, user: StoredUser) {
  if (ctx.method !== "POST") {
    throw new Failure("method_not_allowed", "Method not allowed.");
  }
  if (state.failures >= 5) {
    throw new Failure("too_many_attempts", "Too many failed attempts.", {}, 900);
  }
  const { password } = ctx.body as ReauthenticateRequest;
  if (typeof password !== "string" || password === "") {
    throw invalid("password", "Enter your current password.");
  }
  if (password !== user.password) {
    state.failures += 1;
    throw new Failure("invalid_credentials", "The user name or the password is wrong.");
  }
  state.failures = 0;
  state.reauthenticatedUntil = Date.now() + 5 * 60_000;
  return { reauthenticated_until: new Date(state.reauthenticatedUntil).toISOString() };
}

function requireReauth(): void {
  if (state.reauthenticatedUntil === null || Date.now() >= state.reauthenticatedUntil) {
    throw new Failure(
      "reauth_required",
      "Confirm your current password before performing this sensitive key operation.",
    );
  }
}

function requireDownloadReauth(): void {
  if (state.policy.require_reauth_for_download) {
    requireReauth();
  }
}

function me(ctx: Context, user: StoredUser): Account {
  if (ctx.path[1] === "password") {
    const { current_password, new_password } = ctx.body as PasswordChange;
    if (current_password !== user.password) {
      throw invalid("current_password", "The current password is wrong.");
    }
    const problem = passwordProblem(user.username, new_password);
    if (problem !== undefined) throw invalid("new_password", problem);
    if (new_password === current_password) {
      throw invalid("new_password", "Choose a password you were not using.");
    }
    user.password = new_password;
    user.must_change_password = false;
    state.reauthenticatedUntil = null;
    audit(user, "password.change", user.username);
    return account(user);
  }
  return account(user, true);
}

function viewZoneCompact(user: StoredUser, zone: StoredZone): ZoneCompact {
  const full = viewZone(user, zone);
  return {
    name: full.name,
    kind: full.kind,
    role: full.role,
    rrset_count: full.rrset_count,
    inactive_rrset_count: full.inactive_rrset_count,
    dnssec: full.dnssec,
    disabled: Boolean(full.disabled),
    generate_rule_count: full.generate_rule_count ?? 0,
    record_groups: full.record_groups ?? [],
    tenant_id: full.tenant_id ?? null,
    default_view_role: full.default_view_role ?? null,
    accessible_views: full.accessible_views ?? [],
    version: full.version,
    updated_at: full.updated_at,
  };
}

function zones(ctx: Context, user: StoredUser) {
  if (ctx.method === "GET") {
    const fields = ctx.query.get("fields") ?? "full";
    if (fields !== "full" && fields !== "compact") {
      throw new Failure("malformed_request", "fields must be full or compact.");
    }
    const search = (ctx.query.get("search") ?? "").trim().toLowerCase();
    const visible = [...state.zones.values()]
      .filter((z) => evalZone(user, z).role !== undefined && z.name.includes(search))
      .filter((z) => ctx.query.get("query_log") !== "true" || z.queryLog.enabled)
      .sort((a, b) => a.name.localeCompare(b.name, "en", { numeric: true }));
    const page = paginateExtended(visible, ctx, { allowAll: true });
    return {
      ...page,
      items: page.items.map((z) =>
        fields === "compact" ? viewZoneCompact(user, z) : viewZone(user, z),
      ),
    };
  }
  const body = ctx.body as NewZones;
  if (!user.administrator && !isAnyTenantAdmin(user)) {
    throw new Failure("forbidden", "Only administrators or tenant admins can create zones.");
  }
  return created({ items: createZones(body, user) });
}

function validateTimerBounds(cfg: {
  minimum_refresh?: number;
  min_refresh?: number;
  max_refresh?: number;
  min_retry?: number;
  max_retry?: number;
  min_expire?: number;
  max_expire?: number;
}): void {
  if (
    cfg.minimum_refresh !== undefined &&
    (!Number.isInteger(cfg.minimum_refresh) ||
      cfg.minimum_refresh < 0 ||
      cfg.minimum_refresh > 86400)
  ) {
    throw invalid("transfer", "minimum_refresh must be an integer from 0 to 86400.");
  }
  const effMinRefresh = Math.max(cfg.min_refresh ?? 0, cfg.minimum_refresh ?? 0);
  const pairs: [string, number | undefined, string, number | undefined][] = [
    ["min_refresh", cfg.min_refresh, "max_refresh", cfg.max_refresh],
    ["min_retry", cfg.min_retry, "max_retry", cfg.max_retry],
    ["min_expire", cfg.min_expire, "max_expire", cfg.max_expire],
  ];
  for (const [minName, minVal, maxName, maxVal] of pairs) {
    for (const [name, val] of [
      [minName, minVal],
      [maxName, maxVal],
    ] as const) {
      if (val !== undefined && (!Number.isInteger(val) || val < 0 || val > 31536000)) {
        throw invalid("transfer", `${name} must be an integer from 0 to 31536000.`);
      }
    }
    const effectiveMin = minName === "min_refresh" ? effMinRefresh : (minVal ?? 0);
    if (effectiveMin > 0 && maxVal !== undefined && maxVal > 0 && effectiveMin > maxVal) {
      throw invalid("transfer", `${minName} cannot be greater than ${maxName}.`);
    }
  }
}

function collectTransferTsigKeyNames(cfg: ZoneTransferConfig | null | undefined): string[] {
  if (cfg === null || cfg === undefined) return [];
  const names: string[] = [];
  const add = (value: string | undefined) => {
    const trimmed = value?.trim() ?? "";
    if (trimmed !== "") names.push(trimmed);
  };
  for (const r of cfg.allow_transfer ?? []) for (const k of r.tsig_key_names ?? []) add(k);
  for (const t of cfg.also_notify ?? []) add(t.tsig_key_name);
  for (const p of cfg.primaries ?? []) add(p.tsig_key_name);
  for (const r of cfg.allow_notify ?? []) for (const k of r.tsig_key_names ?? []) add(k);
  for (const gp of cfg.group_profiles ?? []) {
    for (const r of gp.allow_transfer ?? []) for (const k of r.tsig_key_names ?? []) add(k);
    for (const p of gp.primaries ?? []) add(p.tsig_key_name);
    for (const r of gp.allow_notify ?? []) for (const k of r.tsig_key_names ?? []) add(k);
  }
  return names;
}

function hasTransferTsigKey(cfg: ZoneTransferConfig | null | undefined): boolean {
  return collectTransferTsigKeyNames(cfg).length > 0;
}

function validateTransferTsigKeys(
  zone: StoredZone,
  cfg: ZoneTransferConfig | null | undefined,
): void {
  const names = collectTransferTsigKeyNames(cfg);
  if (names.length === 0) return;
  const allowed = new Set<string>();
  const addZoneKeys = (z: StoredZone) => {
    for (const k of z.tsigKeys) {
      if (k.acme_only || (k.rules?.length ?? 0) > 0) {
        continue;
      }
      allowed.add(k.key_name.trim().toLowerCase().replace(/\.$/, ""));
    }
  };
  addZoneKeys(zone);
  if (zone.kind === "secondary" && zone.transfer?.owner_catalog) {
    const catName = zone.transfer.owner_catalog.trim().toLowerCase().replace(/\.$/, "");
    const catZone = state.zones.get(catName);
    if (catZone?.kind === "secondary_catalog") {
      addZoneKeys(catZone);
    }
  }
  for (const rawName of names) {
    const normalized = rawName.trim().toLowerCase().replace(/\.$/, "");
    if (!allowed.has(normalized)) {
      throw invalid(
        "transfer",
        "Every TSIG key in transfer configuration must belong to this zone and not be restricted to ACME or granular rules.",
      );
    }
  }
}

function validateAclRules(
  rules: { cidrs?: string[]; tsig_key_names?: string[] }[] | undefined,
  kindLabel: string,
): void {
  for (const rule of rules ?? []) {
    const cidrs = rule.cidrs ?? [];
    for (const cidr of cidrs) {
      if (canonicalCidr(cidr) === undefined) {
        throw invalid("transfer", `"${cidr}" is not a valid CIDR prefix.`);
      }
    }
    const tsigKeys = (rule.tsig_key_names ?? []).filter((k) => k.trim() !== "");
    if (cidrs.length === 0 && tsigKeys.length === 0) {
      throw invalid("transfer", `Every ${kindLabel} rule requires at least one CIDR or TSIG key.`);
    }
  }
}

function validateTransferConfig(kind: ZoneKind, cfg: ZoneTransferConfig | null | undefined): void {
  if (cfg === null || cfg === undefined) return;
  const isSecondary = kind === "secondary" || kind === "secondary_catalog";
  validateAclRules(cfg.allow_transfer, "allow_transfer");
  validateAclRules(cfg.allow_notify, "allow_notify");
  for (const target of cfg.also_notify ?? []) {
    if (target.address.trim() === "") {
      throw invalid("transfer", "Every NOTIFY target requires an address.");
    }
  }
  for (const primary of cfg.primaries ?? []) {
    if (primary.address.trim() === "") {
      throw invalid("transfer", "Every primary endpoint requires an address.");
    }
  }
  if (isSecondary && cfg.update_forwarding?.enabled) {
    const cidrs = cfg.update_forwarding.allow_cidrs ?? [];
    for (const cidr of cidrs) {
      if (canonicalCidr(cidr) === undefined) {
        throw invalid("transfer", `"${cidr}" is not a valid CIDR prefix.`);
      }
    }
    if (cidrs.length === 0 && !cfg.update_forwarding.require_tsig) {
      throw invalid(
        "transfer",
        "DNS UPDATE forwarding requires at least one allow_cidrs entry or require_tsig=true.",
      );
    }
  }
  validateTimerBounds(cfg);
  for (const profile of cfg.group_profiles ?? []) {
    if (profile.group.trim() === "") {
      throw invalid("transfer", "Every catalog group profile requires a group name.");
    }
    validateAclRules(profile.allow_transfer, "allow_transfer");
    validateAclRules(profile.allow_notify, "allow_notify");
    validateTimerBounds(profile);
  }
}

/** Creates all the zones, or none. */
function createZones(body: NewZones, user: StoredUser): Zone[] {
  const kind: ZoneKind = body.kind ?? "primary";
  const isSecondary = kind === "secondary" || kind === "secondary_catalog";
  const names = body.names.map((name) => name.trim().toLowerCase().replace(/\.$/, ""));
  for (const [i, name] of names.entries()) {
    const problem = nameError(name);
    if (problem !== undefined) throw invalid("names", problem, i);
  }
  const nameservers = body.nameservers ?? [];
  const contact = body.contact ?? "";
  if (!isSecondary) {
    if (nameservers.length === 0) throw invalid("nameservers", "Enter at least one name server.");
    for (const [i, server] of nameservers.entries()) {
      const problem = nameError(server);
      if (problem !== undefined) throw invalid("nameservers", `${server}: ${problem}`, i);
    }
    const badContact = contactError(contact);
    if (badContact !== undefined) throw invalid("contact", badContact);
    // The API has the contact as it is in the SOA record: only people type an address.
    if (contactName(contact) !== contact) {
      throw invalid("contact", "Enter the contact as a name, such as hostmaster.example.net.");
    }
  } else {
    const primaries = body.transfer?.primaries ?? [];
    if (primaries.length === 0) {
      throw invalid("transfer", "At least one primary server is required for a secondary zone.");
    }
    if (hasTransferTsigKey(body.transfer)) {
      throw invalid(
        "transfer",
        "Every TSIG key in transfer configuration must belong to this zone and not be restricted to ACME.",
      );
    }
    validateTransferConfig(kind, body.transfer);
  }
  const tenantId =
    body.tenant_id !== undefined && body.tenant_id !== null && body.tenant_id.trim() !== ""
      ? body.tenant_id.trim()
      : null;
  if (tenantId !== null && !validTenantSlug.test(tenantId)) {
    throw invalid("tenant_id", "Must be a valid tenant slug.");
  }
  if (!user.administrator) {
    if (tenantId === null || !isTenantAdminOf(user, tenantId)) {
      throw new Failure("forbidden", "You can only create zones inside a tenant you administer.");
    }
    const tenant = state.tenants.get(tenantId);
    if (tenant === undefined) {
      throw new Failure("forbidden", "You can only create zones inside a tenant you administer.");
    }
    for (const zname of names) {
      if (!zoneMatchesSuffixes(zname, tenant.allowedZoneSuffixes)) {
        throw new Failure(
          "zone_suffix_forbidden",
          `Zone ${zname} does not match any allowed suffix on tenant ${tenant.slug}.`,
        );
      }
    }
    const counts = tenantResourceCounts(tenant.slug);
    if (tenant.quotas.max_zones > 0 && counts.zones + names.length > tenant.quotas.max_zones) {
      throw new Failure("quota_exceeded", "Tenant max_zones quota exceeded.");
    }
    const addSets = isSecondary ? 0 : names.length * 2;
    if (tenant.quotas.max_rrsets > 0 && counts.rrsets + addSets > tenant.quotas.max_rrsets) {
      throw new Failure("quota_exceeded", "Tenant max_rrsets quota exceeded.");
    }
  } else if (tenantId !== null && !state.tenants.has(tenantId)) {
    throw invalid("tenant_id", "There is no tenant with this slug.");
  }
  const existing = names.flatMap((name, i) =>
    state.zones.has(name) ? [finding("names", `The zone ${name} already exists.`, i)] : [],
  );
  if (existing[0] !== undefined) {
    throw new Failure("zone_exists", existing[0].detail, { errors: existing });
  }
  return names.map((name) => {
    const zone = newZone(
      state,
      name,
      nameservers,
      contact,
      byWeb(user),
      kind,
      body.transfer === undefined || body.transfer === null ? null : structuredClone(body.transfer),
      tenantId,
    );
    const wantAutoCert =
      body.auto_certificate ??
      (state.policy.zone_certificates_enabled && state.policy.zone_certificates_default_enabled);
    if (wantAutoCert && kind === "primary" && !isReverseZoneName(name)) {
      const now = isoAt(0);
      const key = ensureDefaultManagedKey(zone.name, "ecdsa-p384");
      const v1 = buildZoneCertVersion(`${zone.name}-default`, 1, {
        mode: "acme",
        profile: "letsencrypt",
        acme_profile: "classic",
        key_id: key.key_id,
        key_is_global: false,
        key_version: key.current_version,
        key_algorithm: key.algorithm,
        sans: [zone.name, `*.${zone.name}`],
        issuer: "CN=Simulated Let's Encrypt E6",
        not_before: now,
        not_after: isoAt(90 * day),
        issued_at: now,
      });
      const createdCert: StoredZoneCertificate = {
        zone: zone.name,
        cert_id: "default",
        scope: "zone",
        record_name: null,
        mode: "acme",
        enabled: true,
        dns01_enabled: true,
        profile: "letsencrypt",
        acme_profile: "classic",
        include_apex: true,
        include_wildcard: true,
        extra_sans: [],
        key_id: key.key_id,
        key_is_global: false,
        key_version: key.current_version,
        key_algorithm: key.algorithm,
        rotate_on_renew: false,
        status: "waiting_delegation",
        current_version: 1,
        sans: [zone.name, `*.${zone.name}`],
        issuer: v1.issuer,
        serial: v1.serial,
        not_before: v1.not_before,
        not_after: v1.not_after,
        hashes: v1.hashes,
        etag: v1.etag,
        last_error: null,
        last_error_code: null,
        failure_count: 0,
        last_attempt_at: now,
        next_attempt_at: isoAt(30_000),
        ari_window: null,
        created_at: now,
        updated_at: now,
        version: nextVersion(state),
        history: [v1],
      };
      state.zoneCerts.set(zoneCertStorageKey(zone.name, "default"), createdCert);
    }
    audit(user, "zone.create", name, tenantId === null ? null : `tenant=${tenantId}`);
    return viewZone(user, zone);
  });
}

/** Pretends that somebody else saved the same record sets a moment ago. */
function interfere(
  user: StoredUser,
  zone: StoredZone,
  changes: Change[],
  sets: Map<string, StoredSet>,
): void {
  const author = user.username === "admin" ? "editor" : "admin";
  const info: BatchInfo = { time: isoAt(0), author, origin: "api", server: "ns2" };
  applyBatch(
    state,
    zone,
    info,
    changes.map((change) => {
      const { name, type } = change;
      const value = sets.get(setKey(name, type))?.value;
      const ttl = value?.ttl === 900 ? 600 : 900;
      const own = change.op === "put" ? change.records : [];
      return { name, type, value: { ttl, records: value?.records ?? own } };
    }),
    sets,
  );
}

const wasEqual = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

/** What sets would become, without what would stay as it is. */
function changesOf(sets: Map<string, StoredSet>, wanted: Iterable<StoredChange>): HistoryChange[] {
  return [...wanted].flatMap(({ name, type, value }) => {
    const before = sets.get(setKey(name, type))?.value ?? null;
    return wasEqual(before, value) ? [] : [changeOfSet(name, type, before, value)];
  });
}

/** Writes changes that were already checked, or says in a dry run what there would be. */
function edit(
  ctx: Context,
  user: StoredUser,
  zone: StoredZone,
  changes: HistoryChange[],
  problems: Finding[],
  sets: Map<string, StoredSet> = zone.sets,
  metaByKey?: Map<string, StoredSetMeta>,
  viewName = "",
): EditResult {
  if (ctx.query.get("dry_run") === "true") {
    return { batch: null, changes, problems, warnings: [], content_version: zone.content };
  }
  if (problems.length > 0) {
    const detail = "The zone would not be valid with these changes.";
    throw new Failure("invalid_zone", detail, { errors: problems });
  }
  if (changes.length === 0) {
    return { batch: null, changes, problems, warnings: [], content_version: zone.content };
  }
  const { id } = applyBatch(
    state,
    zone,
    byWeb(user),
    changes.map((c) => {
      const name = c.name ?? "";
      const type = c.type ?? "";
      const meta = metaByKey?.get(setKey(name, type));
      return { name, type, value: c.after, ...(meta !== undefined ? { meta } : {}) };
    }),
    sets,
    viewName,
  );
  return { batch: id, changes, problems, warnings: [], content_version: zone.content };
}

/**
 * Canonically orders A (4B) and AAAA (16B) records by unsigned big-endian IP bytes and aligns
 * weights in lockstep, mirroring backend `dns.ParseRRset` and `dns.AlignWeights` (D3-01).
 */
function canonicalizeIPChange(
  type: string,
  records: readonly string[],
  weights: readonly number[] | undefined,
): { records: string[]; weights?: number[] } {
  if (type !== "A" && type !== "AAAA") {
    return {
      records: [...records],
      ...(weights !== undefined ? { weights: [...weights] } : {}),
    };
  }
  const items = records.map((rec, i) => {
    const bytes = parseIPRecord(type, rec);
    return {
      bytes,
      text: bytes === undefined ? rec : formatIPBytes(type, bytes),
      weight: weights?.[i],
    };
  });
  if (items.some((item) => item.bytes === undefined)) {
    return {
      records: [...records],
      ...(weights !== undefined ? { weights: [...weights] } : {}),
    };
  }
  items.sort((a, b) => compareIPBytes(a.bytes ?? [], b.bytes ?? []));
  return {
    records: items.map((item) => item.text),
    ...(weights?.length === records.length
      ? { weights: items.map((item) => item.weight ?? 0) }
      : weights !== undefined
        ? { weights: [...weights] }
        : {}),
  };
}

function validatePutMeta(
  c: Extract<Change, { op: "put" }>,
  view: StoredView | undefined,
  index: number | null,
): void {
  const at = (field: string, detail: string) =>
    new Failure("invalid_request", detail, {
      errors: [{ index, field, name: c.name, type: c.type, detail }],
    });
  if (c.expires_at !== undefined && c.expires_at !== null) {
    if (view !== undefined) throw at("expires_at", "Is not supported in named views.");
    if (
      c.expires_at.length > 40 ||
      !c.expires_at.endsWith("Z") ||
      !isInstant(c.expires_at) ||
      /^0001-01-01T00:00:00(\.0+)?Z$/.test(c.expires_at)
    ) {
      throw at("expires_at", "Must be an instant in UTC, such as 2026-01-31T12:00:00Z, or null.");
    }
  }
  if (c.weights && c.weights.length > 0) {
    if (view !== undefined) throw at("weights", "Is not supported in named views.");
    if (c.type !== "A" && c.type !== "AAAA") {
      throw at("weights", "Weighted round robin supports only A and AAAA.");
    }
    if (c.weights.length !== c.records.length) {
      throw at("weights", "Weights count must match records count.");
    }
    if (c.weights.some((w) => !Number.isInteger(w) || w < 1 || w > 4294967295)) {
      throw at("weights", "Candidate weight must be greater than zero.");
    }
  }
}

function applyChanges(
  ctx: Context,
  user: StoredUser,
  zone: StoredZone,
  view: StoredView | undefined,
  sets: Map<string, StoredSet>,
  changes: Change[],
  singleSet = false,
): EditResult {
  const wanted: StoredChange[] = changes.map((c) => {
    if (c.op === "delete") return { name: c.name, type: c.type, value: null };
    const prev = sets.get(setKey(c.name, c.type))?.meta ?? {};
    const nextMeta: StoredSetMeta = { ...prev };
    if (c.disabled !== undefined) nextMeta.disabled = c.disabled;
    if (c.comment === null || c.comment === "") delete nextMeta.comment;
    else if (c.comment !== undefined) nextMeta.comment = c.comment;
    if (c.expires_at === null) delete nextMeta.expires_at;
    else if (c.expires_at !== undefined) nextMeta.expires_at = c.expires_at;
    if (c.auto_hints !== undefined) nextMeta.auto_hints = c.auto_hints;
    if (c.override_groups !== undefined) {
      if (c.override_groups) nextMeta.override_groups = true;
      else delete nextMeta.override_groups;
    }
    if (c.auto_certificate !== undefined) {
      if (c.auto_certificate) nextMeta.auto_certificate = true;
      else delete nextMeta.auto_certificate;
    }
    if (c.certificate_key_id === null || c.certificate_key_id === "") {
      delete nextMeta.certificate_key_id;
    } else if (c.certificate_key_id !== undefined) {
      nextMeta.certificate_key_id = c.certificate_key_id;
    }
    if (c.certificate_profile === null || c.certificate_profile === "") {
      delete nextMeta.certificate_profile;
    } else if (c.certificate_profile !== undefined) {
      nextMeta.certificate_profile = c.certificate_profile;
    }
    if (c.certificate_extra_sans === null || c.certificate_extra_sans?.length === 0) {
      delete nextMeta.certificate_extra_sans;
    } else if (c.certificate_extra_sans !== undefined) {
      nextMeta.certificate_extra_sans = c.certificate_extra_sans;
    }
    const explicitWeights =
      c.weights !== undefined && c.weights !== null && c.weights.length > 0 ? c.weights : undefined;
    const canonical = canonicalizeIPChange(c.type, c.records, explicitWeights);
    if (c.weights === null || c.weights?.length === 0) {
      delete nextMeta.weights;
    } else if (canonical.weights !== undefined) {
      nextMeta.weights = canonical.weights;
    } else if (
      nextMeta.weights !== undefined &&
      nextMeta.weights.length !== canonical.records.length
    ) {
      delete nextMeta.weights;
    }
    return {
      name: c.name,
      type: c.type,
      value: { ttl: c.ttl ?? 3600, records: canonical.records },
      meta: nextMeta,
    };
  });
  const metaMap = new Map<string, StoredSetMeta>();
  for (const w of wanted) {
    if (w.meta !== undefined) metaMap.set(setKey(w.name, w.type), w.meta);
  }
  const effectiveChanges = wanted.flatMap((w) => {
    const existing = sets.get(setKey(w.name, w.type));
    const before = existing?.value ?? null;
    const prevMeta = existing?.meta ?? {};
    const metaChanged = w.meta !== undefined && !wasEqual(prevMeta, w.meta);
    return !metaChanged && wasEqual(before, w.value)
      ? []
      : [changeOfSet(w.name, w.type, before, w.value)];
  });
  const checkedProblems = checkZone(zone, changes, view);
  const problems = singleSet
    ? checkedProblems.map((p) => ({ ...p, index: null }))
    : checkedProblems;
  const result = edit(ctx, user, zone, effectiveChanges, problems, sets, metaMap, view?.name ?? "");
  if (ctx.query.get("dry_run") !== "true" && view === undefined && result.batch !== null) {
    syncRecordCertsFromChanges(zone, changes);
  }
  return result;
}

function batches(ctx: Context, user: StoredUser, zone: StoredZone): EditResult {
  const { view, sets } = targetView(ctx, user, zone, "editor");
  const { changes } = ctx.body as NewBatch;
  if (changes.length < 1 || changes.length > 1000) {
    throw invalid("changes", "A batch has from 1 to 1000 changes.");
  }
  for (const [index, c] of changes.entries()) {
    if (c.op === "put") validatePutMeta(c, view, index);
  }
  if (scenario.get().conflictNext && ctx.query.get("dry_run") !== "true") {
    scenario.set({ conflictNext: false });
    interfere(user, zone, changes, sets);
  }
  const conflicts = changes.flatMap((change, index) => {
    const current = viewRRsetIn(zone, sets, change.name, change.type);
    if ((current?.version ?? null) === change.version) return [];
    return [{ index, name: change.name, type: change.type, current }];
  });
  if (conflicts.length > 0) {
    throw new Failure("version_conflict", "Some records changed after you read them.", {
      conflicts,
    });
  }
  return applyChanges(ctx, user, zone, view, sets, changes);
}

function singleRrset(
  ctx: Context,
  user: StoredUser,
  zone: StoredZone,
  rawName: string,
  rawType: string,
) {
  const { view, sets } = targetView(ctx, user, zone, ctx.method === "GET" ? "viewer" : "editor");
  const setName = rawName.toLowerCase();
  const setType = canonicalType(rawType);
  const current = viewRRsetIn(zone, sets, setName, setType);
  if (ctx.method === "GET") {
    if (current === null) throw notFound();
    return withTag(current);
  }
  if (ctx.method === "DELETE") {
    if (current === null) throw notFound();
    requireMatch(ctx, current, ownVersion);
    applyChanges(
      ctx,
      user,
      zone,
      view,
      sets,
      [{ op: "delete", name: setName, type: setType, version: current.version }],
      true,
    );
    return nothing;
  }
  if (ctx.method === "PUT") {
    requireMatch(ctx, current, ownVersion);
    const body = ctx.body as RRsetInput;
    const change: Extract<Change, { op: "put" }> = {
      op: "put",
      name: setName,
      type: setType,
      version: current?.version ?? null,
      records: body.records,
      ...(body.ttl !== undefined ? { ttl: body.ttl } : {}),
      ...(body.disabled !== undefined ? { disabled: body.disabled } : {}),
      ...(body.comment !== undefined ? { comment: body.comment } : {}),
      ...(body.expires_at !== undefined ? { expires_at: body.expires_at } : {}),
      ...(body.auto_hints !== undefined ? { auto_hints: body.auto_hints } : {}),
      ...(body.sync_ptr !== undefined ? { sync_ptr: body.sync_ptr } : {}),
      ...(body.weights !== undefined ? { weights: body.weights } : {}),
      ...(body.override_groups !== undefined ? { override_groups: body.override_groups } : {}),
      ...(body.auto_certificate !== undefined ? { auto_certificate: body.auto_certificate } : {}),
      ...(body.certificate_key_id !== undefined
        ? { certificate_key_id: body.certificate_key_id }
        : {}),
      ...(body.certificate_profile !== undefined
        ? { certificate_profile: body.certificate_profile }
        : {}),
      ...(body.certificate_extra_sans !== undefined
        ? { certificate_extra_sans: body.certificate_extra_sans }
        : {}),
    };
    validatePutMeta(change, view, null);
    return withTag(applyChanges(ctx, user, zone, view, sets, [change], true));
  }
  throw new Failure("route_not_found", "The API has no such path.");
}

function rrsets(ctx: Context, user: StoredUser, zone: StoredZone) {
  const { view, sets } = targetView(ctx, user, zone, "viewer");
  const ev = evalZone(user, zone);
  const name = ctx.query.get("name")?.toLowerCase();
  const search = (ctx.query.get("search") ?? "").toLowerCase();
  const type = ctx.query.get("type") ?? "";
  const includeInherited = ctx.query.get("include_inherited") === "true";
  if (includeInherited) {
    const composed = composeTarget(zone, view, undefined, ev.defaultViewRole !== null, (g) =>
      canSeeGroup(user, g),
    );
    const list = composed.entries
      .filter((s) => name === undefined || s.name === name)
      .filter((s) => s.name.includes(search) && (type === "" || s.type === type))
      .filter((v) => ctx.query.get("active") !== "false" || !v.active);
    return paginateExtended(list, ctx, { allowAll: true });
  }
  const list = [...sets.values()]
    .filter((s) => name === undefined || s.name === name)
    .filter((s) => s.name.includes(search) && (type === "" || s.type === type))
    .sort((a, b) => compareNames(a.name, b.name) || order(a.type) - order(b.type))
    .flatMap((s) => viewRRsetIn(zone, sets, s.name, s.type) ?? [])
    .filter((v) => ctx.query.get("active") !== "false" || !v.active);
  return paginateExtended(list, ctx, { allowAll: true });
}

const typeOrder = ["SOA", "NS", "DS", "A", "AAAA", "CNAME", "MX", "TXT"];
function order(type: string): number {
  const index = typeOrder.indexOf(type);
  return index < 0 ? typeOrder.length + type.charCodeAt(0) : index;
}

/** The history has no serial, which each server sets. */
function withoutSerial<T extends StoredChange["value"]>(type: string | null, value: T): T {
  if (type !== "SOA" || value === null) return value;
  return { ...value, records: value.records.map((r) => r.split(" ").with(2, "0").join(" ")) };
}

function history(ctx: Context, user: StoredUser, zone: StoredZone) {
  const ev = evalZone(user, zone);
  let requestedView: string | undefined;
  if (ctx.query.has("view")) {
    requestedView = targetView(ctx, user, zone, "viewer").viewName;
  }
  const name = ctx.query.get("name")?.trim().toLowerCase();
  const type = ctx.query.get("type");
  const items = zone.history.flatMap((batch) => {
    const batchView = zone.historyViews.get(batch.id) ?? "";
    if (requestedView !== undefined) {
      if (batchView !== requestedView) return [];
    } else if (ev.defaultViewRole !== null) {
      if (batchView !== "") return [];
    } else if (ev.viewRole(batchView) === null) {
      return [];
    }
    const changes = batch.changes.filter(
      (c) =>
        (ev.defaultViewRole !== null || c.item === "rrset") &&
        (name === undefined || c.name === name) &&
        (type === null || c.type === type),
    );
    const shown = changes.map((c) => ({
      ...c,
      before: withoutSerial(c.type, c.before),
      after: withoutSerial(c.type, c.after),
    }));
    return changes.length === 0 ? [] : [{ ...batch, changes: shown }];
  });
  return paginate(items, ctx);
}

/** The values that a restoration asks for, by set. */
function restored(zone: StoredZone, body: RestoreTarget, viewName = ""): Map<string, StoredChange> {
  const position = zone.history.findIndex(
    (b) => b.id === body.batch && (zone.historyViews.get(b.id) ?? "") === viewName,
  );
  const batch = zone.history[position];
  if (batch === undefined) throw notFound();
  const wanted = new Map<string, StoredChange>();
  const want = ({ name, type }: HistoryChange, value: StoredChange["value"]) => {
    if (name !== null && type !== null) wanted.set(setKey(name, type), { name, type, value });
  };
  if (body.scope === "instant") {
    // Undo every later batch in the same view, from the newest to the oldest.
    for (const later of zone.history.slice(0, position)) {
      if ((zone.historyViews.get(later.id) ?? "") !== viewName) continue;
      for (const c of later.changes.filter((item) => item.applied)) want(c, c.before);
    }
    return wanted;
  }
  for (const c of batch.changes) {
    if (body.scope === "rrset" && (c.name !== body.name || c.type !== body.type)) continue;
    want(c, body.value === "after" ? c.after : c.before);
  }
  if (wanted.size === 0) throw notFound();
  return wanted;
}

function restore(ctx: Context, user: StoredUser, zone: StoredZone): EditResult {
  const { view, sets, viewName } = targetView(ctx, user, zone, "editor");
  const body = ctx.body as RestoreTarget;
  if (ctx.query.get("dry_run") !== "true") {
    requireMatch(ctx, viewZone(user, zone), (z) => z.content_version);
  }
  const changes = changesOf(sets, restored(zone, body, viewName).values());
  const asBatch = changes.map(({ name, type, after }): Change => {
    const set = { name: name ?? "", type: type ?? "" };
    return after === null
      ? { op: "delete", ...set, version: "" }
      : { op: "put", ...set, version: null, ...after };
  });
  return edit(ctx, user, zone, changes, checkZone(zone, asBatch, view), sets, undefined, viewName);
}

/** Moves the DNSSEC process forward when a waiting period has ended (specs/006). */
function advance(zone: StoredZone): void {
  const { dnssec } = zone;
  if (dnssec.wait_until === null || Date.parse(dnssec.wait_until) > Date.now()) return;
  dnssec.wait_until = null;
  if (dnssec.state === "disabling") {
    Object.assign(dnssec, { state: "unsigned", denial: null, keys: [], next_step: null });
  } else if (dnssec.next_step === "wait_zone_ttl") {
    dnssec.next_step = "replace_ds";
  } else {
    dnssec.state = "active";
    dnssec.next_step = null;
    dnssec.keys = dnssec.keys.slice(1).map((k) => ({ ...k, state: "active" }));
  }
  const server = { time: isoAt(0), author: "", origin: "server", server: "ns1" } as const;
  dnssec.version = record(state, zone, server, [changeOf("dnssec", "changed")]).id;
}

/** What an administrator can do now: confirm only what is not waiting. */
function allowedActions({ state: current, next_step }: StoredZone["dnssec"]): DnssecAction[] {
  switch (current) {
    case "unsigned":
      return ["enable"];
    case "awaiting_ds":
      return ["confirm-ds", "set-denial", "disable"];
    case "active":
      return ["roll-key", "set-denial", "disable"];
    case "rolling":
      if (next_step === "replace_ds") return ["confirm-ds", "cancel"];
      return next_step === "wait_zone_ttl" ? ["cancel"] : [];
    case "disabling":
      return next_step === "remove_ds" ? ["confirm-ds-removed", "cancel"] : [];
  }
}

function viewDnssec(zone: StoredZone): Dnssec {
  advance(zone);
  const { state: current, denial, keys, next_step, wait_until, version } = zone.dnssec;
  const allowed = allowedActions(zone.dnssec);
  // The DS records the registrar has to have: during replace_ds, both new and current (specs/006).
  const published: { key: StoredZone["dnssec"]["keys"][number]; use: "current" | "new" }[] = [];
  if (current === "rolling") {
    const incoming = keys.filter((k) => k.state === "incoming");
    const outgoing = keys.filter((k) => k.state === "outgoing");
    if (next_step === "replace_ds") {
      published.push(
        ...incoming.map((key) => ({ key, use: "new" as const })),
        ...outgoing.map((key) => ({ key, use: "current" as const })),
      );
    } else if (next_step === "wait_zone_ttl") {
      published.push(...outgoing.map((key) => ({ key, use: "current" as const })));
    } else {
      published.push(...incoming.map((key) => ({ key, use: "current" as const })));
    }
  } else if (current !== "disabling") {
    published.push(
      ...keys.filter((k) => k.state === "active").map((key) => ({ key, use: "current" as const })),
    );
  }
  const warnings: Finding[] = [];
  if (
    (zone.name === "ip6.arpa" || zone.name.endsWith(".ip6.arpa")) &&
    denial !== "nsec" &&
    (allowed.includes("enable") || allowed.includes("set-denial"))
  ) {
    warnings.push(
      finding(
        "denial",
        "In a zone of ip6.arpa, NSEC3 takes many times the memory of NSEC. Use NSEC: the names of such a zone are easy to list in any case.",
      ),
    );
  }
  return {
    state: current,
    denial,
    next_denial: null,
    next_step,
    wait_until,
    allowed_actions: allowed,
    keys: keys.map(
      ({
        id,
        key_tag,
        algorithm,
        key_bits,
        private_status,
        dnskey,
        state: keyState,
        created_at,
      }) => ({
        id,
        key_tag,
        algorithm,
        key_bits,
        private_status,
        dnskey,
        state: keyState,
        created_at,
      }),
    ),
    ds: published.map(({ key: { key_tag, algorithm, digest }, use }) => ({
      key_tag,
      algorithm,
      digest_type: 2,
      digest,
      use,
      record: `${String(key_tag)} ${String(algorithm)} 2 ${digest}`,
    })),
    warnings,
    version,
  };
}

function dnssecImportKey(ctx: Context, user: StoredUser, zone: StoredZone): Answer {
  requireCapability(user, zone, "manage_dnssec");
  if (zone.kind !== "primary") {
    throw new Failure("zone_read_only", `DNSSEC does not apply to ${zone.kind} zones.`);
  }
  const view = viewDnssec(zone);
  requireMatch(ctx, view, ownVersion);
  const body = ctx.body as DnssecKeyImportRequest;
  const rawKey = body.private_key.trim();
  if (rawKey === "") throw invalid("private_key", "Must not be empty.");
  const mode = body.mode ?? "import";
  if (mode === "roll_import") {
    if (body.ds_already_published) {
      throw invalid("ds_already_published", "Only applies when mode is import.");
    }
    if (body.denial !== undefined) {
      throw invalid("denial", "Only applies when mode is import.");
    }
  }
  const isBind = rawKey.includes("Private-key-format:");
  const isPem = rawKey.includes("BEGIN ");
  if (!isBind && !isPem) {
    throw invalid("private_key", "Key must be in PEM or BIND v1.3 .private format.");
  }
  if (isPem && rawKey.includes("ENCRYPTED") && (!body.passphrase || body.passphrase === "")) {
    throw invalid("passphrase", "Passphrase is required to decrypt this encrypted PEM key.");
  }
  const current = zone.dnssec;
  if (mode === "import" && current.state !== "unsigned") {
    throw new Failure("dnssec_wrong_state", "Zone must be unsigned for initial key import.");
  }
  if (mode === "roll_import" && current.state !== "active") {
    throw new Failure("dnssec_wrong_state", "Zone must be active to start a rollover import.");
  }
  const alg: 8 | 10 | 13 | 14 | 15 | 16 = body.algorithm ?? 13;
  const bits = alg === 14 ? 384 : alg === 16 ? 456 : alg === 8 || alg === 10 ? 2048 : 256;
  const imported = newKey(
    zone.name,
    `imp:${rawKey}`,
    mode === "roll_import" ? "incoming" : "active",
    isoAt(0),
    {
      algorithm: alg,
      key_bits: bits,
      private_status: "present",
      ds_state: mode === "import" && body.ds_already_published ? "published" : "unpublished",
    },
  );
  if (current.keys.some((k) => k.key_tag === imported.key_tag)) {
    throw new Failure(
      "key_tag_collision",
      "A DNSSEC key with the same key tag already exists in this zone.",
    );
  }
  if (mode === "import") {
    current.denial = body.denial ?? "nsec3";
    current.keys = [imported];
    if (body.ds_already_published) {
      current.state = "active";
      current.next_step = null;
      current.wait_until = null;
    } else {
      current.state = "awaiting_ds";
      current.next_step = "publish_ds";
      current.wait_until = null;
    }
  } else {
    const longest = Math.max(300, ...[...zone.sets.values()].map((s) => s.value.ttl));
    current.state = "rolling";
    current.next_step = "wait_zone_ttl";
    current.wait_until = isoAt(longest * 1000);
    current.keys = [...current.keys.map((k) => ({ ...k, state: "outgoing" as const })), imported];
  }
  current.version = record(state, zone, byWeb(user), [
    changeOf("dnssec", mode === "import" ? "created" : "changed"),
  ]).id;
  audit(user, "dnssec.import_key", zone.name, `mode=${mode} key_tag=${String(imported.key_tag)}`);
  return withTag(viewDnssec(zone), 201);
}

function dnssecExportKey(ctx: Context, user: StoredUser, zone: StoredZone, keyId: string): Answer {
  requireCapability(user, zone, "manage_dnssec");
  requireDownloadReauth();
  const key = zone.dnssec.keys.find((k) => k.id === keyId);
  if (key === undefined) throw notFound();
  if (key.private_status !== "present") {
    throw new Failure(
      "secret_missing",
      "The private part of this DNSSEC key is not available on this server.",
    );
  }
  const body = ctx.body as DnssecKeyExportRequest;
  const requireEnc = state.policy.require_encrypted_export;
  const format = body.format ?? (requireEnc ? "pkcs8_encrypted_pem" : "pkcs8_pem");
  const pass = body.passphrase ?? "";
  if (requireEnc && format !== "pkcs8_encrypted_pem") {
    throw invalid(
      "format",
      "Server policy requires pkcs8_encrypted_pem with a passphrase of at least 12 characters.",
    );
  }
  if (format === "pkcs8_encrypted_pem") {
    if (pass.length < 12) {
      throw invalid(
        "passphrase",
        "Passphrase of at least 12 characters is required for pkcs8_encrypted_pem.",
      );
    }
  } else if (pass !== "") {
    throw invalid("passphrase", "Only applies when format is pkcs8_encrypted_pem.");
  }
  const filenameBase = `K${zone.name}.+${String(key.algorithm).padStart(3, "0")}+${String(key.key_tag).padStart(5, "0")}`;
  const b64Body = `MIIBsimulated${fakeHex(`exp:${zone.name}:${key.id}:${format}`, 40)}==`;
  let privateKey: string;
  let publicKey: string | null = null;
  if (format === "pkcs8_encrypted_pem") {
    privateKey = syntheticPem(["ENCRYPTED", "PRIVATE", "KEY"], b64Body);
  } else if (format === "pkcs8_pem") {
    privateKey = syntheticPem(["PRIVATE", "KEY"], b64Body);
  } else {
    privateKey = `Private-key-format: v1.3\nAlgorithm: ${String(key.algorithm)} (ECDSAP256SHA256)\nPrivateKey: ${fakeHex(`bind:${key.id}`, 44)}=\n`;
    publicKey = `${zone.name}. IN DNSKEY ${key.dnskey}\n`;
  }
  audit(user, "dnssec.export_key", zone.name, `key_tag=${String(key.key_tag)} format=${format}`);
  const resp: DnssecKeyExportResponse = {
    id: key.id,
    zone: zone.name,
    key_tag: key.key_tag,
    algorithm: key.algorithm,
    key_bits: key.key_bits,
    format,
    filename_base: filenameBase,
    private_key: privateKey,
    public_key: publicKey,
  };
  return new Answer(200, resp, noStoreHeaders);
}

function dnssec(
  ctx: Context,
  user: StoredUser,
  zone: StoredZone,
  action?: string,
  extra?: string,
  third?: string,
) {
  if (action === "keys") {
    if (extra === "import" && third === undefined && ctx.method === "POST") {
      return dnssecImportKey(ctx, user, zone);
    }
    if (extra !== undefined && third === "export" && ctx.method === "POST") {
      return dnssecExportKey(ctx, user, zone, extra);
    }
    throw new Failure("route_not_found", "The API has no such path.");
  }
  const view = viewDnssec(zone);
  if (action === undefined) return withTag(view);
  requireCapability(user, zone, "manage_dnssec");
  requireMatch(ctx, view, ownVersion);
  const body = ctx.body as DnssecOptions;
  const current = zone.dnssec;
  if (!view.allowed_actions.some((a) => a === action)) {
    const confirms = action === "confirm-ds" || action === "confirm-ds-removed";
    if (confirms && current.wait_until !== null) {
      throw new Failure("dnssec_waiting", "Resolvers may still have the old answers.", {
        available_at: current.wait_until,
      });
    }
    throw new Failure("dnssec_wrong_state", "The zone is not in the right state for this action.");
  }
  const wait = isoAt((body.ds_ttl ?? 86400) * 1000);
  switch (action as DnssecAction) {
    case "enable":
      current.state = "awaiting_ds";
      current.next_step = "publish_ds";
      current.denial = body.denial ?? "nsec3";
      current.keys = [
        newKey(zone.name, nextVersion(state), "active", isoAt(0), {
          ...(body.algorithm !== undefined ? { algorithm: body.algorithm } : {}),
          ...(body.key_bits !== undefined ? { key_bits: body.key_bits } : {}),
          ds_state: "unpublished",
        }),
      ];
      break;
    case "confirm-ds":
      if (current.state === "awaiting_ds") {
        current.state = "active";
        current.next_step = null;
        current.keys = current.keys.map((k) => ({ ...k, ds_state: "published" as const }));
      } else {
        current.next_step = "wait_ds_ttl";
        current.wait_until = wait;
        current.keys = current.keys.map((k) =>
          k.state === "incoming" ? { ...k, ds_state: "published" as const } : k,
        );
      }
      break;
    case "roll-key": {
      const longest = Math.max(...[...zone.sets.values()].map((s) => s.value.ttl));
      current.state = "rolling";
      current.next_step = "wait_zone_ttl";
      current.wait_until = isoAt(longest * 1000);
      current.keys = [
        ...current.keys.map((k) => ({ ...k, state: "outgoing" as const })),
        newKey(zone.name, nextVersion(state), "incoming", isoAt(0), {
          ...(body.algorithm !== undefined ? { algorithm: body.algorithm } : {}),
          ...(body.key_bits !== undefined ? { key_bits: body.key_bits } : {}),
          ds_state: "unpublished",
        }),
      ];
      break;
    }
    case "cancel":
      current.state = "active";
      current.next_step = null;
      current.wait_until = null;
      current.keys = current.keys.slice(0, 1).map((k) => ({ ...k, state: "active" }));
      break;
    case "disable":
      current.state = "disabling";
      current.next_step = "remove_ds";
      break;
    case "confirm-ds-removed":
      current.next_step = "wait_ds_ttl";
      current.wait_until = wait;
      current.keys = current.keys.map((k) => ({ ...k, ds_state: "removed" as const }));
      break;
    case "set-denial":
      if (body.denial === undefined) throw invalid("denial", "Choose nsec3 or nsec.");
      current.denial = body.denial;
      break;
  }
  const what = view.state === "unsigned" ? "created" : "changed";
  current.version = record(state, zone, byWeb(user), [changeOf("dnssec", what)]).id;
  audit(user, `dnssec.${action.replaceAll("-", "_")}`, zone.name);
  return withTag(viewDnssec(zone));
}

const listLimit = 100;

/** What an account or a zone may have only once, and up to a limit. */
function checkNewName(items: { name: string }[], name: string, taken: string): void {
  if (items.some((item) => item.name === name)) {
    throw new Failure("name_in_use", taken, { errors: [finding("name", taken)] });
  }
  if (items.length >= listLimit) {
    const detail = "The limit of 100 was reached. Delete one first.";
    throw new Failure("limit_reached", detail, { errors: [finding(null, detail)] });
  }
}

function decodeB64Length(b64: string): number | null {
  const clean = b64.trim();
  if (clean === "" || clean.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(clean)) return null;
  const pad = clean.endsWith("==") ? 2 : clean.endsWith("=") ? 1 : 0;
  return (clean.length / 4) * 3 - pad;
}

function parseMockBindConf(
  raw: string,
  zoneName: string,
): { label: string; algorithm: TsigAlgorithm; secret: string } {
  const nameMatch = /key\s+"([^"]+)"\s*\{/i.exec(raw);
  const algMatch = /algorithm\s+([a-z0-9-]+)\s*;/i.exec(raw);
  const secretMatch = /secret\s+"([^"]+)"\s*;/i.exec(raw);
  if (!nameMatch?.[1] || !algMatch?.[1] || !secretMatch?.[1]) {
    throw invalid(
      "bind_conf",
      'Expected BIND stanza: key "<name>" { algorithm hmac-sha256; secret "<base64>"; };',
    );
  }
  const full = nameMatch[1].trim().toLowerCase().replace(/\.$/, "");
  const suffix = `.${zoneName.toLowerCase()}`;
  const label = full.endsWith(suffix) ? full.slice(0, -suffix.length) : full;
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(label)) {
    throw invalid(
      "bind_conf",
      "Key name in bind_conf must be a single DNS label or belong directly to this zone.",
    );
  }
  const algRaw = algMatch[1].toLowerCase();
  if (algRaw !== "hmac-sha256" && algRaw !== "hmac-sha512") {
    throw invalid("bind_conf", "Algorithm in bind_conf must be hmac-sha256 or hmac-sha512.");
  }
  const secret = secretMatch[1].trim();
  const minBytes = algRaw === "hmac-sha512" ? 64 : 32;
  const decodedLen = decodeB64Length(secret);
  if (decodedLen === null || decodedLen < minBytes) {
    throw invalid(
      "bind_conf",
      `TSIG secret for ${algRaw} must be valid Base64 of at least ${String(minBytes)} bytes.`,
    );
  }
  return { label, algorithm: algRaw, secret };
}

function formatMockBindConf(keyName: string, algorithm: TsigAlgorithm, secret: string): string {
  return `key "${keyName}." {\n\talgorithm ${algorithm};\n\tsecret "${secret}";\n};\n`;
}

function tsigTransferEligible(
  acmeOnly: boolean,
  rules: { pattern: string; types: string[] }[] | null | undefined,
  expiresAt: string | null,
): boolean {
  if (acmeOnly || (rules?.length ?? 0) > 0) return false;
  if (expiresAt !== null && Date.parse(expiresAt) <= Date.now()) return false;
  return true;
}

function makeTsigSecret(seed: string, algorithm: TsigAlgorithm): string {
  return algorithm === "hmac-sha512"
    ? `simulated${fakeHex(seed, 77)}==`
    : `simulated${fakeHex(seed, 34)}=`;
}

function tsigKeys(
  ctx: Context,
  user: StoredUser,
  zone: StoredZone,
  id?: string,
  subAction?: string,
) {
  requireCapability(user, zone, "manage_tsig");
  if (ctx.method === "GET" && id === undefined) return paginate(zone.tsigKeys, ctx);
  if (id !== undefined && subAction === "rotate" && ctx.method === "POST") {
    const key = zone.tsigKeys.find((k) => k.id === id);
    if (key === undefined) throw notFound();
    requireMatch(ctx, key, ownVersion);
    const body = ctx.body as TsigKeyRotateRequest;
    const hasSecretField = "secret" in body;
    const hasBindField = "bind_conf" in body;
    if (!hasSecretField && !hasBindField) {
      throw invalid("secret", "Provide secret (or null to generate) or bind_conf.");
    }
    const hasSecretVal = typeof body.secret === "string" && body.secret !== "";
    const hasBindVal = typeof body.bind_conf === "string" && body.bind_conf !== "";
    if (hasSecretVal && hasBindVal) {
      throw invalid("bind_conf", "Cannot be combined with secret.");
    }
    let nextSecret: string;
    if (hasBindVal) {
      const parsed = parseMockBindConf(body.bind_conf ?? "", zone.name);
      if (parsed.label !== key.name) {
        throw invalid("bind_conf", "Key name in bind_conf does not match this TSIG key.");
      }
      if (parsed.algorithm !== key.algorithm) {
        throw invalid("bind_conf", "Algorithm in bind_conf does not match this TSIG key.");
      }
      nextSecret = parsed.secret;
    } else if (hasSecretVal) {
      const minBytes = key.algorithm === "hmac-sha512" ? 64 : 32;
      const decodedLen = decodeB64Length(body.secret ?? "");
      if (decodedLen === null || decodedLen < minBytes) {
        throw invalid(
          "secret",
          `TSIG secret for ${key.algorithm} must be valid Base64 of at least ${String(minBytes)} bytes.`,
        );
      }
      nextSecret = (body.secret ?? "").trim();
    } else {
      nextSecret = makeTsigSecret(`rot:${key.id}:${nextVersion(state)}`, key.algorithm);
    }
    const updated: TsigKey = {
      ...key,
      private_status: "present",
      version: nextVersion(state),
    };
    zone.tsigKeys = zone.tsigKeys.map((k) => (k.id === key.id ? updated : k));
    state.tsigSecrets.set(`${zone.name}:${key.id}`, nextSecret);
    audit(user, "tsig_key.rotate", key.name);
    return new Answer(
      200,
      { tsig_key: updated, secret: nextSecret },
      { ETag: `"${updated.version}"`, ...noStoreHeaders },
    );
  }
  if (id !== undefined && subAction === "export" && ctx.method === "POST") {
    requireDownloadReauth();
    const key = zone.tsigKeys.find((k) => k.id === id);
    if (key === undefined) throw notFound();
    if (key.private_status === "missing") {
      throw new Failure("secret_missing", "The secret of this TSIG key is missing on this server.");
    }
    const body = ctx.body as TsigKeyExportRequest;
    const secret =
      state.tsigSecrets.get(`${zone.name}:${key.id}`) ?? makeTsigSecret(key.id, key.algorithm);
    audit(user, "tsig_key.export", key.name, `format=${body.format}`);
    const resp: TsigKeyExportResponse = {
      id: key.id,
      name: key.name,
      key_name: key.key_name,
      zone: zone.name,
      algorithm: key.algorithm,
      format: body.format,
      secret: body.format === "base64" ? secret : null,
      bind_conf:
        body.format === "bind_conf"
          ? formatMockBindConf(key.key_name, key.algorithm, secret)
          : null,
    };
    return new Answer(200, resp, noStoreHeaders);
  }
  if (id !== undefined && subAction === undefined && ctx.method === "PUT") {
    const key = zone.tsigKeys.find((k) => k.id === id);
    if (key === undefined) throw notFound();
    requireMatch(ctx, key, ownVersion);
    const body = ctx.body as TsigKeyUpdateRequest;
    if (body.acme_only && (body.rules?.length ?? 0) > 0) {
      throw invalid("rules", "Cannot combine acme_only with granular rules.");
    }
    if (body.acme_name !== null && (!body.acme_only || !isInside(body.acme_name, [zone.name]))) {
      throw invalid("acme_name", "Must be a name of this zone, or null.");
    }
    if (body.expires_at !== null && Date.parse(body.expires_at) <= Date.now()) {
      throw invalid("expires_at", "Must be in the future, or null.");
    }
    const updated: TsigKey = {
      id: key.id,
      name: key.name,
      key_name: key.key_name,
      algorithm: key.algorithm,
      owner: key.owner,
      acme_only: body.acme_only,
      acme_name: body.acme_only ? body.acme_name : null,
      ...(body.rules && body.rules.length > 0 ? { rules: body.rules } : {}),
      allow_transfer_eligible: tsigTransferEligible(body.acme_only, body.rules, body.expires_at),
      private_status: key.private_status ?? "present",
      created_at: key.created_at,
      expires_at: body.expires_at,
      version: nextVersion(state),
    };
    zone.tsigKeys = zone.tsigKeys.map((k) => (k.id === key.id ? updated : k));
    audit(user, "tsig_key.update", key.name);
    return withTag(updated);
  }
  if (id !== undefined && subAction === undefined && ctx.method === "DELETE") {
    const key = zone.tsigKeys.find((k) => k.id === id);
    if (key === undefined) throw notFound();
    requireMatch(ctx, key, ownVersion);
    zone.tsigKeys = zone.tsigKeys.filter((k) => k !== key);
    state.tsigSecrets.delete(`${zone.name}:${key.id}`);
    audit(user, "tsig_key.delete", key.name);
    return nothing;
  }
  if (id !== undefined || ctx.method !== "POST") {
    throw new Failure("route_not_found", "The API has no such path.");
  }
  const body = ctx.body as NewTsigKey;
  const hasBindConf = typeof body.bind_conf === "string" && body.bind_conf.trim() !== "";
  const hasSecret = typeof body.secret === "string" && body.secret.trim() !== "";
  if (hasBindConf && hasSecret) {
    throw invalid("bind_conf", "Cannot be combined with secret.");
  }
  if (body.acme_only && (body.rules?.length ?? 0) > 0) {
    throw invalid("rules", "Cannot combine acme_only with granular rules.");
  }
  let keyName = (body.name ?? "").trim();
  let algorithm: TsigAlgorithm = body.algorithm ?? "hmac-sha256";
  let secretValue: string;
  if (hasBindConf) {
    const parsed = parseMockBindConf(body.bind_conf ?? "", zone.name);
    if (keyName !== "" && keyName !== parsed.label) {
      throw invalid("bind_conf", "Key name in bind_conf does not match name.");
    }
    if (body.algorithm !== undefined && body.algorithm !== parsed.algorithm) {
      throw invalid("bind_conf", "Algorithm in bind_conf does not match algorithm.");
    }
    keyName = parsed.label;
    algorithm = parsed.algorithm;
    secretValue = parsed.secret;
  } else if (hasSecret) {
    const minBytes = algorithm === "hmac-sha512" ? 64 : 32;
    const decodedLen = decodeB64Length(body.secret ?? "");
    if (decodedLen === null || decodedLen < minBytes) {
      throw invalid(
        "secret",
        `TSIG secret for ${algorithm} must be valid Base64 of at least ${String(minBytes)} bytes.`,
      );
    }
    secretValue = (body.secret ?? "").trim();
  } else {
    secretValue = "";
  }
  const problem = nameError(keyName);
  if (problem !== undefined) throw invalid("name", problem);
  checkNewName(zone.tsigKeys, keyName, "This zone already has a key with this name.");
  if (body.acme_name !== null && (!body.acme_only || !isInside(body.acme_name, [zone.name]))) {
    throw invalid("acme_name", "Must be a name of this zone, or null.");
  }
  const newId = nextVersion(state);
  if (secretValue === "") secretValue = makeTsigSecret(newId, algorithm);
  const key: TsigKey = {
    id: newId,
    name: keyName,
    key_name: `${keyName}.${zone.name}`,
    algorithm,
    owner: user.username,
    acme_only: body.acme_only,
    acme_name: body.acme_only ? body.acme_name : null,
    ...(body.rules && body.rules.length > 0 ? { rules: body.rules } : {}),
    allow_transfer_eligible: tsigTransferEligible(body.acme_only, body.rules, body.expires_at),
    private_status: "present",
    created_at: isoAt(0),
    expires_at: body.expires_at,
    version: nextVersion(state),
  };
  zone.tsigKeys = [...zone.tsigKeys, key];
  state.tsigSecrets.set(`${zone.name}:${key.id}`, secretValue);
  audit(user, "tsig_key.create", key.name);
  return new Answer(201, { tsig_key: key, secret: secretValue }, noStoreHeaders);
}

/** Whether a complete name is of one of some zones. */
function isInside(name: string, zoneNames: string[]): boolean {
  const full = absolute(`${name}.`.replace(/\.\.$/, "."), "");
  return zoneNames.some((zone) => relative(full, zone) !== undefined);
}

const rank: Record<Role, number> = { viewer: 0, editor: 1, zone_admin: 2, administrator: 3 };

function tokens(ctx: Context, user: StoredUser, id?: string) {
  if (ctx.method === "GET") return paginate(user.tokens, ctx);
  if (ctx.method === "DELETE") {
    const token = user.tokens.find((t) => t.id === id);
    if (token === undefined) throw notFound();
    requireMatch(ctx, token, ownVersion);
    user.tokens = user.tokens.filter((t) => t !== token);
    audit(user, "token.delete", token.name);
    return nothing;
  }
  const body = ctx.body as NewToken;
  if (body.name.trim() === "") throw invalid("name", "Enter a name.");
  checkNewName(user.tokens, body.name, "You already have a token with this name.");
  const hasAllGroups = Boolean(body.all_record_groups);
  const explicitGroups = body.record_groups ?? [];
  const hasGroups = hasAllGroups || explicitGroups.length > 0;
  if (hasAllGroups && explicitGroups.length > 0) {
    throw invalid("record_groups", "Cannot set both all_record_groups and record_groups.");
  }
  const explicitViews = body.views ?? [];
  const explicitCaps = body.capabilities ?? [];
  if (
    body.acme_only &&
    (explicitViews.length > 0 ||
      hasGroups ||
      explicitCaps.length > 0 ||
      (body.rules?.length ?? 0) > 0)
  ) {
    throw invalid(
      "acme_only",
      "Cannot combine acme_only with views, record_groups, capabilities, or rules.",
    );
  }
  if (body.manage_keys || body.export_private_keys) {
    const keyField = body.manage_keys ? "manage_keys" : "export_private_keys";
    if (body.acme_only) {
      throw invalid(keyField, "Cannot combine key management scopes with acme_only.");
    }
    if ((body.rules?.length ?? 0) > 0) {
      throw invalid(keyField, "Cannot combine key management scopes with granular record rules.");
    }
    if (explicitViews.length > 0) {
      throw invalid(
        keyField,
        "Cannot combine key management scopes with explicit view restrictions.",
      );
    }
  }
  if (body.acme_only && body.role !== "editor") {
    throw invalid("role", "A token restricted to ACME challenges has the role editor.");
  }
  if (body.acme_name !== null && (!body.acme_only || nameError(body.acme_name) !== undefined)) {
    throw invalid("acme_name", "Must be a complete name, or null.");
  }
  const zonesList = body.zones;
  if (zonesList !== null) {
    if (zonesList.length === 0 && !hasGroups) {
      throw invalid("zones", "Enter at least one zone.");
    }
    for (const [i, zoneName] of zonesList.entries()) {
      const z = state.zones.get(zoneName);
      if (z === undefined || evalZone(user, z).role === undefined) {
        throw invalid("zones", "There is no such zone.", i);
      }
    }
  }
  for (const [i, gname] of explicitGroups.entries()) {
    const g = state.recordGroups.get(gname);
    if (g === undefined || groupRoleOf(user, g) === null) {
      throw invalid("record_groups", "There is no such record group.", i);
    }
  }
  for (const [i, entry] of explicitViews.entries()) {
    const z = state.zones.get(entry.zone);
    if (z === undefined) throw invalid("views", "There is no such zone.", i);
    if (zonesList !== null && !zonesList.includes(entry.zone)) {
      throw invalid("views", "Zone must be included in zones.", i);
    }
    const ev = evalZone(user, z);
    if (entry.views.length === 0) throw invalid("views", "Select at least one view.", i);
    for (const vn of entry.views) {
      if (vn !== "@default" && !validViewName.test(vn)) {
        throw invalid("views", "Invalid view name.", i);
      }
      const actual = vn === "@default" ? "" : vn;
      const vr = ev.viewRole(actual);
      if (vr === null) throw invalid("views", "There is no such view.", i);
      if (rank[vr] < rank[body.role]) {
        throw invalid("role", "A token cannot do more than your account in these views.");
      }
    }
  }
  if (explicitCaps.length > 0) {
    if (body.role === "viewer") {
      throw invalid(
        "capabilities",
        "Capabilities require role editor, zone_admin, or administrator.",
      );
    }
    for (const [i, cap] of explicitCaps.entries()) {
      if (!allCapabilityNames.includes(cap)) {
        throw invalid("capabilities", "Unknown capability.", i);
      }
      if (explicitViews.length > 0 && cap !== "manage_groups_binding") {
        throw invalid(
          "capabilities",
          "Whole-zone capabilities cannot be combined with explicit views (only manage_groups_binding is allowed).",
          i,
        );
      }
    }
  }

  const bestRoles: Role[] = [];
  if (zonesList === null) {
    if (user.administrator) bestRoles.push("administrator");
    else {
      for (const z of state.zones.values()) {
        const r = evalZone(user, z).role;
        if (r !== undefined) bestRoles.push(r);
      }
      for (const g of state.recordGroups.values()) {
        const gr = groupRoleOf(user, g);
        if (gr === "group_admin") bestRoles.push("zone_admin");
        else if (gr === "editor") bestRoles.push("editor");
        else if (gr === "viewer") bestRoles.push("viewer");
      }
    }
  } else if (zonesList.length > 0) {
    for (const zn of zonesList) {
      const r = roleIn(user, zn);
      if (r !== undefined) bestRoles.push(r);
    }
    if (bestRoles.some((r) => rank[r] < rank[body.role])) {
      throw invalid("role", "A token cannot do more than your account in these zones.");
    }
  } else {
    // Groups-only token
    const targetGroups = hasAllGroups
      ? [...state.recordGroups.values()].filter((g) => groupRoleOf(user, g) !== null)
      : explicitGroups
          .map((n) => state.recordGroups.get(n))
          .filter((g): g is StoredRecordGroup => g !== undefined);
    for (const g of targetGroups) {
      const gr = groupRoleOf(user, g);
      if (gr === "group_admin") bestRoles.push("zone_admin");
      else if (gr === "editor") bestRoles.push("editor");
      else if (gr === "viewer") bestRoles.push("viewer");
    }
  }
  if (bestRoles.length === 0 || bestRoles.every((r) => rank[r] < rank[body.role])) {
    throw invalid("role", "A token cannot do more than your account in these zones.");
  }

  const token: Token = {
    id: nextVersion(state),
    name: body.name,
    role: body.role,
    zones: body.zones,
    ...(explicitViews.length > 0 ? { views: explicitViews } : {}),
    ...(body.all_record_groups ? { all_record_groups: true } : {}),
    ...(explicitGroups.length > 0 ? { record_groups: [...explicitGroups].sort() } : {}),
    ...(explicitCaps.length > 0 ? { capabilities: [...explicitCaps].sort() } : {}),
    acme_only: body.acme_only,
    acme_name: body.acme_name,
    ...(body.rules && body.rules.length > 0 ? { rules: body.rules } : {}),
    manage_keys: Boolean(body.manage_keys),
    export_private_keys: Boolean(body.export_private_keys),
    download_zone_certificates: Boolean(body.download_zone_certificates),
    ...(body.certificates && body.certificates.length > 0
      ? { certificates: [...body.certificates] }
      : {}),
    created_at: isoAt(0),
    expires_at: body.expires_at,
    last_used_at: null,
    version: nextVersion(state),
  };
  user.tokens = [...user.tokens, token];
  audit(user, "token.create", token.name);
  return created({ token, secret: `simulated-${fakeHex(token.id, 40)}` });
}

function checkTenantAdminTargetUser(
  caller: StoredUser,
  target: StoredUser,
  resourceTenantId: string | null,
  write: boolean,
  collection: boolean,
): void {
  if (caller.administrator) return;
  if (!isAnyTenantAdmin(caller)) {
    throw new Failure("forbidden", "Only administrators or tenant admins can do this.");
  }
  if (!collection) {
    if (resourceTenantId === null || !isTenantAdminOf(caller, resourceTenantId)) {
      throw notFound();
    }
    const tenant = state.tenants.get(resourceTenantId);
    if (!tenant?.members.has(target.username)) throw notFound();
    if (write && target.administrator) throw notFound();
    return;
  }
  for (const t of state.tenants.values()) {
    if (isTenantAdminOf(caller, t.slug) && t.members.has(target.username)) return;
  }
  throw notFound();
}

function users(ctx: Context, caller: StoredUser, rest: string[]) {
  const [username, section, targetName] = rest;
  if (username !== undefined && (section === "permissions" || section === "group-permissions")) {
    const target = state.users.get(username);
    if (target === undefined) {
      if (!caller.administrator && !isAnyTenantAdmin(caller)) {
        throw new Failure("forbidden", "Only administrators can do this.");
      }
      throw notFound();
    }
    if (section === "permissions") return permissions(ctx, caller, target, targetName);
    return groupPermissions(ctx, caller, target, targetName);
  }
  requireAdministrator(caller);
  if (username === undefined) {
    if (ctx.method === "GET") {
      const all = [...state.users.values()].sort((a, b) => a.username.localeCompare(b.username));
      return paginate(all.map(publicUser), ctx);
    }
    const body = ctx.body as NewUser;
    const name = body.username.trim().toLowerCase();
    if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(name)) {
      throw invalid("username", "Use letters, digits, dots, hyphens and underscores.");
    }
    if (state.users.has(name)) {
      const detail = `The account ${name} already exists.`;
      throw new Failure("user_exists", detail, { errors: [finding("username", detail)] });
    }
    const problem = passwordProblem(name, body.password);
    if (problem !== undefined) throw invalid("password", problem);
    const added: StoredUser = {
      username: name,
      email: body.email,
      administrator: body.administrator,
      active: true,
      must_change_password: true,
      created_at: isoAt(0),
      last_sign_in_at: null,
      version: nextVersion(state),
      password: body.password,
      permissions: [],
      groupPermissions: [],
      tokens: [],
    };
    state.users.set(name, added);
    audit(caller, "user.create", name);
    return withTag(publicUser(added), 201);
  }
  const user = state.users.get(username);
  if (user === undefined) throw notFound();
  if (ctx.method === "GET") return withTag(publicUser(user));

  requireMatch(ctx, publicUser(user), ownVersion);
  const change = (ctx.body ?? {}) as UserChange;
  const others = [...state.users.values()].some((u) => u !== user && u.administrator && u.active);
  const leaves =
    ctx.method === "DELETE" || change.administrator === false || change.active === false;
  if (user.administrator && user.active && leaves && !others) {
    throw new Failure(
      "last_administrator",
      "This is the last active administrator. Make another account an administrator first.",
    );
  }
  if (ctx.method === "DELETE") {
    state.users.delete(user.username);
    for (const t of state.tenants.values()) t.members.delete(user.username);
    audit(caller, "user.delete", user.username);
    return nothing;
  }
  if (change.password !== undefined) {
    if (user === caller) {
      throw invalid("password", "Change your own password in your account, with the current one.");
    }
    const problem = passwordProblem(user.username, change.password);
    if (problem !== undefined) throw invalid("password", problem);
    user.password = change.password;
    user.must_change_password = true;
    audit(caller, "user.password_reset", user.username);
  } else {
    Object.assign(user, change);
    audit(caller, "user.update", user.username);
  }
  user.version = nextVersion(state);
  return withTag(publicUser(user));
}

function permissions(ctx: Context, caller: StoredUser, user: StoredUser, zoneName?: string) {
  if (zoneName === undefined) {
    if (ctx.method !== "GET") throw new Failure("method_not_allowed", "Method not allowed.");
    checkTenantAdminTargetUser(caller, user, null, false, true);
    const list = caller.administrator
      ? user.permissions
      : user.permissions.filter((p) => {
          const z = state.zones.get(p.zone);
          return (
            z !== undefined &&
            z.tenantId !== null &&
            isTenantAdminOf(caller, z.tenantId) &&
            (state.tenants.get(z.tenantId)?.members.has(user.username) ?? false)
          );
        });
    return paginate(list, ctx);
  }
  const zone = state.zones.get(zoneName);
  if (zone === undefined) {
    checkTenantAdminTargetUser(caller, user, null, ctx.method !== "GET", false);
    throw notFound();
  }
  checkTenantAdminTargetUser(caller, user, zone.tenantId, ctx.method !== "GET", false);
  const current = user.permissions.find((p) => p.zone === zoneName) ?? null;
  if (ctx.method === "GET") {
    if (current === null) throw notFound();
    return withTag(current);
  }
  const others = user.permissions.filter((p) => p !== current);
  if (ctx.method === "DELETE") {
    if (current === null) throw notFound();
    requireMatch(ctx, current, ownVersion);
    user.permissions = others;
    audit(caller, "permission.delete", user.username, current.zone);
    return nothing;
  }
  requireMatch(ctx, current, ownVersion);
  const body = ctx.body as PermissionInput;
  const viewsMode = body.views_mode ?? "all";
  if (body.role === "none" && viewsMode !== "explicit") {
    throw invalid("views_mode", "Role none requires views_mode explicit.");
  }
  let viewsList: ViewPermission[] = [];
  if (viewsMode === "all") {
    if (body.views && body.views.length > 0) {
      throw invalid("views", "Views map is only allowed when views_mode is explicit.");
    }
  } else {
    const rawViews = body.views ?? [];
    if (rawViews.length === 0) {
      throw invalid("views", "At least one view entry is required when views_mode is explicit.");
    }
    const seen = new Set<string>();
    for (const [i, entry] of rawViews.entries()) {
      if (entry.view !== "@default" && !validViewName.test(entry.view)) {
        throw invalid("views", "Invalid view name.", i);
      }
      if (seen.has(entry.view)) throw invalid("views", "Duplicate view entry.", i);
      seen.add(entry.view);
    }
    if (body.role === "none" && !rawViews.some((v) => v.role === "viewer" || v.role === "editor")) {
      throw invalid("views", "At least one view must allow viewer or editor when role is none.");
    }
    viewsList = [...rawViews].sort((a, b) =>
      a.view === "@default" ? -1 : b.view === "@default" ? 1 : a.view.localeCompare(b.view),
    );
  }
  let caps = defaultZoneCapabilities(body.role);
  if (body.capabilities !== undefined && body.capabilities !== null) {
    const merged: ZoneCapabilities = {
      ...caps,
      ...body.capabilities,
      ...(body.capabilities.manage_certificates ? { download_certificates: true } : {}),
    };
    const nonDownloadAny =
      merged.manage_dnssec ||
      merged.manage_views ||
      merged.manage_transfers ||
      merged.manage_tsig ||
      merged.manage_groups_binding ||
      merged.manage_generate ||
      merged.manage_options ||
      Boolean(merged.manage_certificates);
    if (body.role === "none" && anyCap(merged)) {
      throw invalid("capabilities", "Capabilities require role viewer, editor, or zone_admin.");
    }
    if (body.role === "viewer" && nonDownloadAny) {
      throw invalid(
        "capabilities",
        "Viewer role only allows the download_certificates capability.",
      );
    }
    caps = body.role === "none" ? defaultZoneCapabilities("none") : merged;
  }
  const recordRules = body.record_rules ?? [];
  if (recordRules.length > 0 && (body.capabilities === undefined || body.capabilities === null)) {
    caps = { ...caps, manage_tsig: false, manage_groups_binding: false };
  }
  const permission: Permission = {
    zone: zoneName,
    role: body.role,
    views_mode: viewsMode,
    views: viewsList,
    capabilities: caps,
    record_rules: recordRules,
    version: nextVersion(state),
  };
  user.permissions = [...others, permission].sort((a, b) => a.zone.localeCompare(b.zone));
  audit(caller, "permission.set", user.username, `${body.role} in ${zoneName}`);
  return withTag(permission);
}

function groupPermissions(ctx: Context, caller: StoredUser, user: StoredUser, groupName?: string) {
  if (groupName === undefined) {
    if (ctx.method !== "GET") throw new Failure("method_not_allowed", "Method not allowed.");
    checkTenantAdminTargetUser(caller, user, null, false, true);
    const list = caller.administrator
      ? user.groupPermissions
      : user.groupPermissions.filter((gp) => {
          const g = state.recordGroups.get(gp.group);
          return (
            g !== undefined &&
            g.tenantId !== null &&
            isTenantAdminOf(caller, g.tenantId) &&
            (state.tenants.get(g.tenantId)?.members.has(user.username) ?? false)
          );
        });
    return paginate(list, ctx);
  }
  if (!validGroupName.test(groupName)) throw notFound();
  const group = state.recordGroups.get(groupName);
  if (group === undefined) {
    checkTenantAdminTargetUser(caller, user, null, ctx.method !== "GET", false);
    throw notFound();
  }
  checkTenantAdminTargetUser(caller, user, group.tenantId, ctx.method !== "GET", false);
  const current = user.groupPermissions.find((gp) => gp.group === groupName) ?? null;
  if (ctx.method === "GET") {
    if (current === null) throw notFound();
    return withTag(current);
  }
  const others = user.groupPermissions.filter((gp) => gp !== current);
  if (ctx.method === "DELETE") {
    if (current === null) throw notFound();
    requireMatch(ctx, current, ownVersion);
    user.groupPermissions = others;
    audit(caller, "group_permission.delete", user.username, groupName);
    return nothing;
  }
  requireMatch(ctx, current, ownVersion);
  const { role } = ctx.body as GroupPermissionInput;
  const gp: GroupPermission = { group: groupName, role, version: nextVersion(state) };
  user.groupPermissions = [...others, gp].sort((a, b) => a.group.localeCompare(b.group));
  audit(caller, "group_permission.set", user.username, `${role} on ${groupName}`);
  return withTag(gp);
}

function viewTenant(t: StoredTenant): Tenant {
  const counts = tenantResourceCounts(t.slug);
  return {
    slug: t.slug,
    name: t.name,
    description: t.description,
    quotas: { ...t.quotas },
    allowed_zone_suffixes: [...t.allowedZoneSuffixes],
    zone_count: counts.zones,
    rrset_count: counts.rrsets,
    record_group_count: counts.groups,
    member_count: t.members.size,
    created_at: t.created_at,
    version: t.version,
  };
}

function validateTenantFields(
  body: NewTenant | TenantUpdate,
  needSlug: boolean,
): {
  slug: string;
  name: string;
  description: string;
  quotas: Tenant["quotas"];
  allowedZoneSuffixes: string[];
} {
  let slug = "";
  if (needSlug) {
    slug = (body as NewTenant).slug.trim();
    if (!validTenantSlug.test(slug)) {
      throw invalid(
        "slug",
        "Must start with a lowercase letter or digit and contain only lowercase letters, digits, hyphens and underscores.",
      );
    }
  }
  const name = body.name.trim();
  if (name === "" || name.length > 128) {
    throw invalid("name", "Must be from 1 to 128 characters.");
  }
  const description = body.description ?? "";
  if (description.length > 500) {
    throw invalid("description", "Description has at most 500 characters.");
  }
  const q = body.quotas ?? {};
  const quotas = {
    max_zones: q.max_zones ?? 0,
    max_rrsets: q.max_rrsets ?? 0,
    max_record_groups: q.max_record_groups ?? 0,
    max_views_per_zone: q.max_views_per_zone ?? 0,
    max_zone_certificates: q.max_zone_certificates ?? 0,
  };
  for (const [field, val, max] of [
    ["max_zones", quotas.max_zones, 1_000_000],
    ["max_rrsets", quotas.max_rrsets, 1_000_000],
    ["max_record_groups", quotas.max_record_groups, 1_000_000],
    ["max_views_per_zone", quotas.max_views_per_zone, 32],
    ["max_zone_certificates", quotas.max_zone_certificates, 1_000_000],
  ] as const) {
    if (!Number.isInteger(val) || val < 0 || val > max) {
      throw invalid("quotas", `${field} must be a whole number from 0 to ${String(max)}.`);
    }
  }
  const rawSuffixes = body.allowed_zone_suffixes ?? [];
  const allowedZoneSuffixes: string[] = [];
  for (const [i, s] of rawSuffixes.entries()) {
    const clean = s.trim().toLowerCase().replace(/\.$/, "");
    if (clean === "" || nameError(clean) !== undefined) {
      throw invalid("allowed_zone_suffixes", "Must be a valid DNS suffix.", i);
    }
    if (!allowedZoneSuffixes.includes(clean)) allowedZoneSuffixes.push(clean);
  }
  return { slug, name, description, quotas, allowedZoneSuffixes };
}

function tenants(ctx: Context, caller: StoredUser, rest: string[]) {
  const [slug, section, memberName] = rest;
  if (slug === undefined) {
    if (ctx.method === "GET") {
      const visible = [...state.tenants.values()]
        .filter((t) => caller.administrator || t.members.has(caller.username))
        .sort((a, b) => a.slug.localeCompare(b.slug));
      return paginate(visible.map(viewTenant), ctx);
    }
    if (ctx.method === "POST") {
      requireAdministrator(caller);
      const parsed = validateTenantFields(ctx.body as NewTenant, true);
      if (state.tenants.has(parsed.slug)) {
        const detail = `The tenant ${parsed.slug} already exists.`;
        throw new Failure("name_in_use", detail, { errors: [finding("slug", detail)] });
      }
      const createdTenant: StoredTenant = {
        slug: parsed.slug,
        name: parsed.name,
        description: parsed.description,
        quotas: parsed.quotas,
        allowedZoneSuffixes: parsed.allowedZoneSuffixes,
        created_at: isoAt(0),
        version: nextVersion(state),
        members: new Map(),
      };
      state.tenants.set(createdTenant.slug, createdTenant);
      audit(caller, "tenant.create", createdTenant.slug);
      return withTag(viewTenant(createdTenant), 201);
    }
    throw new Failure("method_not_allowed", "Method not allowed.");
  }

  if (!validTenantSlug.test(slug)) throw notFound();
  const tenant = state.tenants.get(slug);

  if (section === "members") {
    if (!caller.administrator && !isAnyTenantAdmin(caller)) {
      throw new Failure("forbidden", "Only administrators or tenant admins can manage members.");
    }
    if (tenant === undefined || (!caller.administrator && !isTenantAdminOf(caller, slug))) {
      throw notFound();
    }
    if (memberName === undefined) {
      if (ctx.method !== "GET") throw new Failure("method_not_allowed", "Method not allowed.");
      const list = [...tenant.members.values()]
        .filter((m) => {
          if (caller.administrator) return true;
          const u = state.users.get(m.username);
          return u !== undefined && !u.administrator;
        })
        .sort((a, b) => a.username.localeCompare(b.username));
      return paginate(list, ctx);
    }
    const target = state.users.get(memberName.toLowerCase());
    const current = target === undefined ? null : (tenant.members.get(target.username) ?? null);
    if (
      !caller.administrator &&
      (target === undefined || target.administrator || current === null)
    ) {
      throw notFound();
    }
    if (ctx.method === "GET") {
      if (current === null) throw notFound();
      return withTag(current);
    }
    if (ctx.method === "DELETE") {
      if (current === null || target === undefined) throw notFound();
      requireMatch(ctx, current, ownVersion);
      tenant.members.delete(target.username);
      audit(caller, "tenant_member.delete", `${slug}/${target.username}`);
      return nothing;
    }
    if (ctx.method === "PUT") {
      if (target === undefined) throw notFound();
      requireMatch(ctx, current, ownVersion);
      const { role } = ctx.body as TenantMemberInput;
      const member: TenantMember = {
        tenant: slug,
        username: target.username,
        role,
        version: nextVersion(state),
      };
      tenant.members.set(target.username, member);
      audit(caller, "tenant_member.set", `${slug}/${target.username}`, role);
      return withTag(member);
    }
    throw new Failure("method_not_allowed", "Method not allowed.");
  }

  if (section !== undefined) throw new Failure("route_not_found", "The API has no such path.");
  if (tenant === undefined || (!caller.administrator && !tenant.members.has(caller.username))) {
    throw notFound();
  }
  if (ctx.method === "GET") return withTag(viewTenant(tenant));
  requireAdministrator(caller);
  requireMatch(ctx, viewTenant(tenant), ownVersion);
  if (ctx.method === "PUT") {
    const parsed = validateTenantFields(ctx.body as TenantUpdate, false);
    tenant.name = parsed.name;
    tenant.description = parsed.description;
    tenant.quotas = parsed.quotas;
    tenant.allowedZoneSuffixes = parsed.allowedZoneSuffixes;
    tenant.version = nextVersion(state);
    audit(caller, "tenant.update", tenant.slug);
    return withTag(viewTenant(tenant));
  }
  if (ctx.method === "DELETE") {
    const force = ctx.query.get("force") === "true";
    const counts = tenantResourceCounts(tenant.slug);
    if (counts.zones > 0 || counts.groups > 0) {
      throw new Failure(
        "tenant_in_use",
        "This tenant still has assigned zones or record groups. Reassign or delete them first.",
      );
    }
    if (tenant.members.size > 0 && !force) {
      throw new Failure(
        "tenant_in_use",
        "This tenant still has members. Remove them or delete with force=true.",
      );
    }
    state.tenants.delete(tenant.slug);
    audit(caller, "tenant.delete", tenant.slug, `force=${String(force)}`);
    return nothing;
  }
  throw new Failure("method_not_allowed", "Method not allowed.");
}

/** How something that turns itself off is now. */
function viewSwitch({ enabled, until: end }: Switch): Switch {
  const over = end !== null && Date.parse(end) <= Date.now();
  return enabled && !over ? { enabled, until: end } : { enabled: false, until: null };
}

function status(user: StoredUser): Status {
  const { server } = scenario.get();
  const total = state.servers.length - 1;
  const warnings: Status["warnings"] = scenario.get().warning
    ? [{ code: "backup_disabled", detail: "No copy of the data is being made." }]
    : [];
  const hasCountryViews = [...state.zones.values()].some((z) =>
    [...z.views.values()].some((v) => v.countries.length > 0),
  );
  if (user.administrator && hasCountryViews) {
    warnings.push({
      code: "geoip_unavailable",
      detail:
        "Country views are configured, but no GeoIP database is loaded. Country conditions will not match.",
    });
  }
  return {
    server: "ns1",
    state: server,
    since: isoAt(-25 * 60_000),
    peers_total: total,
    peers_connected: server === "isolated" ? 0 : server === "partial" ? total - 1 : total,
    pending_batches: server === "synchronized" ? 0 : 17,
    missing_secrets: 0,
    query_log: viewSwitch(state.queryLog),
    debug: viewSwitch(state.debug),
    geoip: { configured: false, loaded: false, updated_at: null },
    warnings,
  };
}

function servers(ctx: Context, user: StoredUser, id?: string) {
  requireAdministrator(user);
  if (ctx.method === "GET") {
    const { server } = scenario.get();
    const list = state.servers.map((s) => {
      if (s.self) return { ...s, state: server };
      if (server !== "isolated" || !s.connected) return s;
      return {
        ...s,
        state: "partial" as const,
        connected: false,
        lag_ms: null,
        pending_batches: 17,
      };
    });
    return paginate(list, ctx);
  }
  const target = state.servers.find((s) => s.id === id);
  if (target === undefined) throw notFound();
  if (target.self) {
    throw new Failure("own_server", "A server cannot retire itself. Use another one.");
  }
  requireMatch(ctx, target, ownVersion);
  state.servers = state.servers.filter((s) => s !== target);
  audit(user, "server.retire", target.name);
  return nothing;
}

/** End of something that stays on for at most 72 hours (specs/014). */
function until(hours: number | null): string | null {
  if (hours === null) return null;
  if (!Number.isInteger(hours) || hours < 1 || hours > 72) {
    throw invalid("hours", "Choose from 1 to 72 hours.");
  }
  return isoAt(hours * hour);
}

function serverSwitch(ctx: Context, user: StoredUser, what: "debug" | "queryLog") {
  requireAdministrator(user);
  const view = (): ServerSwitch => ({ ...state[what], ...viewSwitch(state[what]) });
  if (ctx.method === "PUT") {
    requireMatch(ctx, view(), ownVersion);
    const { enabled, hours } = ctx.body as ServerSwitchChange;
    if (enabled && hours === null) throw invalid("hours", "Choose from 1 to 72 hours.");
    state[what] = {
      enabled,
      until: enabled ? until(hours) : null,
      version: nextVersion(state),
    };
    const action = what === "debug" ? "debug" : "query_log";
    audit(user, `${action}.${enabled ? "enable" : "disable"}`, "ns1");
  }
  return withTag(view());
}

function zoneRoutes(ctx: Context, user: StoredUser, name: string | undefined, rest: string[]) {
  const zone = visibleZone(user, name);
  const [section, extra, third] = rest;
  switch (section) {
    case undefined:
      if (ctx.method === "DELETE") {
        requireManageZone(user, zone);
        requireMatch(ctx, viewZone(user, zone), ownVersion);
        state.zones.delete(zone.name);
        for (const u of state.users.values()) {
          u.permissions = u.permissions.filter((p) => p.zone !== zone.name);
        }
        audit(user, "zone.delete", zone.name);
        return nothing;
      }
      return withTag(viewZone(user, zone));
    case "rrsets":
      if (extra !== undefined && third !== undefined && rest.length === 3) {
        return singleRrset(ctx, user, zone, extra, third);
      }
      return rrsets(ctx, user, zone);
    case "views":
      return views(ctx, user, zone, extra);
    case "generate":
      return generateRules(ctx, user, zone, extra);
    case "batches":
      return batches(ctx, user, zone);
    case "history":
      return history(ctx, user, zone);
    case "restore":
      return withTag(restore(ctx, user, zone));
    case "dnssec":
      return dnssec(ctx, user, zone, extra, third, rest[3]);
    case "tsig-keys":
      return tsigKeys(ctx, user, zone, extra, third);
    case "certificate":
      return zoneCertSingleRoute(ctx, user, zone, "default", rest.slice(1));
    case "certificates":
      return zoneCertsCollectionRoute(ctx, user, zone, rest.slice(1));
    case "keys":
      return managedKeysRoute(ctx, user, zone, rest.slice(1));
    case "query-log": {
      requireCapability(user, zone, "manage_options");
      requireMatch(ctx, viewZone(user, zone), ownVersion);
      const { enabled, hours } = ctx.body as ZoneSwitchChange;
      zone.queryLog = { enabled, until: enabled ? until(hours) : null };
      zone.version = record(state, zone, byWeb(user), [changeOf("zone", "changed")]).id;
      audit(user, `zone.query_log.${enabled ? "enable" : "disable"}`, zone.name);
      return withTag(viewZone(user, zone));
    }
    case "ecs": {
      requireCapability(user, zone, "manage_options");
      requireMatch(ctx, viewZone(user, zone), ownVersion);
      const { enabled } = ctx.body as ZoneEcsChange;
      zone.ecsEnabled = enabled;
      zone.version = record(state, zone, byWeb(user), [changeOf("zone", "changed")]).id;
      audit(user, `zone.ecs.${enabled ? "enable" : "disable"}`, zone.name);
      return withTag(viewZone(user, zone));
    }
    case "options": {
      requireCapability(user, zone, "manage_options");
      requireMatch(ctx, viewZone(user, zone), ownVersion);
      const body = ctx.body as ZoneOptionsChange;
      if ("tenant_id" in body) {
        requireAdministrator(user);
        const tid = body.tenant_id?.trim() ?? "";
        if (tid === "") {
          zone.tenantId = null;
        } else {
          if (!validTenantSlug.test(tid) || !state.tenants.has(tid)) {
            throw invalid("tenant_id", "There is no tenant with this slug.");
          }
          zone.tenantId = tid;
        }
      }
      if (body.disabled !== undefined) {
        zone.disabled = body.disabled;
      }
      if ("alias_of" in body) {
        const val = body.alias_of?.trim().replace(/\.$/, "") ?? "";
        zone.aliasOf = val === "" ? null : val;
      }
      if ("template" in body) {
        const val = body.template?.trim().replace(/\.$/, "") ?? "";
        zone.template = val === "" ? null : val;
      }
      if ("auto_ptr" in body) {
        const ap = body.auto_ptr;
        zone.autoPtr = ap?.enabled ? { ...ap } : null;
      }
      if ("confine_to_zone" in body) {
        zone.confineToZone = body.confine_to_zone ?? null;
      }
      if ("report_channel" in body) {
        const rc = body.report_channel ?? null;
        zone.reportChannel = rc === null ? null : rc.trim().replace(/\.$/, "");
      }
      if ("record_groups" in body) {
        requireCapability(user, zone, "manage_groups_binding");
        if (zone.kind !== "primary" || zone.aliasOf !== null) {
          throw new Failure(
            "zone_read_only",
            "Record groups can only be attached to primary non-alias zones.",
          );
        }
        zone.recordGroups = validateRecordGroupList(user, body.record_groups);
      }
      zone.version = record(state, zone, byWeb(user), [changeOf("zone", "changed")]).id;
      audit(user, "zone.options", zone.name);
      return withTag(viewZone(user, zone));
    }
    case "import": {
      const { view: targetV, sets, viewName } = targetView(ctx, user, zone, "editor");
      if (zone.kind !== "primary") {
        throw new Failure(
          "zone_read_only",
          "This zone is read-only and cannot be edited directly.",
        );
      }
      const body = ctx.body as ImportZoneInput;
      const dryRun = ctx.query.get("dry_run") === "true";
      const genModeRaw: string = body.generate_mode ?? "dynamic";
      if (genModeRaw !== "dynamic" && genModeRaw !== "expand") {
        throw invalid("generate_mode", 'Must be "dynamic" or "expand".');
      }
      const genMode = genModeRaw;
      const allLines = body.content.split("\n").map((l) => l.trim());
      const parsed: StoredChange[] = [];
      const importedRules: StoredGenerateRule[] = [];
      for (const line of allLines) {
        if (line === "" || line.startsWith(";")) continue;
        if (/^\$generate\b/i.test(line)) {
          const parsedRule = parseGenerateDirectiveMock(line, zone.name, viewName);
          if (genMode === "dynamic") {
            importedRules.push(parsedRule);
          } else {
            const { count, exact } = rangeCountOfRule(parsedRule);
            if (!exact || count > maxGenerateXfrExpand) {
              throw invalid(
                "content",
                `$GENERATE expansion exceeds the maximum of ${String(maxGenerateXfrExpand)} records.`,
              );
            }
            for (let i = 0; i < count; i++) {
              const entry = synthesizeEntryAt(parsedRule, zone.name, BigInt(i));
              const relOwner = relative(entry.name, zone.name) ?? "@";
              parsed.push({
                name: relOwner,
                type: entry.type,
                value: { ttl: entry.ttl, records: entry.records },
              });
            }
          }
          continue;
        }
        if (line.startsWith("$")) continue;
        const [recPart = "", commentPart = ""] = line.split(";", 2);
        const fields = recPart.trim().split(/\s+/);
        if (fields.length < 4) continue;
        const [ownerRaw = "@", ttlOrClass = "300", maybeClass = "IN", ...rest] = fields;
        const ttl = /^\d+$/.test(ttlOrClass) ? Number(ttlOrClass) : 300;
        const typeIdx = maybeClass.toUpperCase() === "IN" ? 0 : -1;
        const type = typeIdx === 0 ? (rest[0] ?? "") : maybeClass;
        const rdata = (typeIdx === 0 ? rest.slice(1) : rest).join(" ").trim();
        if (!type || !rdata) continue;
        const owner =
          ownerRaw === "@" || ownerRaw === `${zone.name}.`
            ? "@"
            : ownerRaw.replace(new RegExp(`\\.${zone.name}\\.?$`, "i"), "");
        const lowComment = commentPart.toLowerCase();
        const cIdx = lowComment.indexOf("comment:");
        const prefix = cIdx >= 0 ? lowComment.slice(0, cIdx) : lowComment;
        const disabled = prefix.includes("disabled");
        const comment = cIdx >= 0 ? commentPart.slice(cIdx + "comment:".length).trim() : "";
        const meta: StoredSetMeta = {
          ...(disabled ? { disabled: true } : {}),
          ...(comment !== "" ? { comment } : {}),
        };
        parsed.push({
          name: owner,
          type: type.toUpperCase(),
          value: { ttl, records: [rdata] },
          meta,
        });
      }
      if (importedRules.length > 0) {
        requireCapability(user, zone, "manage_generate");
        const ruleMap = targetV ? targetV.generateRules : zone.generateRules;
        const baseCount = body.overwrite ? 0 : ruleMap.size;
        if (baseCount + importedRules.length > maxGenerateRules) {
          throw new Failure(
            "limit_reached",
            `A zone or view can have at most ${String(maxGenerateRules)} $GENERATE rules.`,
            {
              errors: [
                finding(
                  null,
                  `A zone or view can have at most ${String(maxGenerateRules)} $GENERATE rules.`,
                ),
              ],
            },
          );
        }
        if (!dryRun) {
          if (body.overwrite) ruleMap.clear();
          for (const rule of importedRules) {
            const id = `gen-${nextVersion(state)}`;
            rule.id = id;
            rule.version = nextVersion(state);
            ruleMap.set(id, rule);
          }
          zone.version = record(
            state,
            zone,
            byWeb(user),
            [changeOf("zone", "changed")],
            viewName,
          ).id;
        }
      }
      const effective = parsed.filter((p) => {
        const cur = sets.get(setKey(p.name, p.type));
        if (cur === undefined) return true;
        return !wasEqual(cur.value, p.value) || !wasEqual(cur.meta ?? {}, p.meta ?? {});
      });
      if (!dryRun && (effective.length > 0 || importedRules.length > 0)) {
        if (effective.length > 0) {
          applyBatch(state, zone, byWeb(user), effective, sets, viewName);
        }
        audit(user, "zone.import", viewName === "" ? zone.name : `${zone.name}/${viewName}`);
      }
      const res: ImportZoneResult = {
        format: body.format === undefined || body.format === "auto" ? "bind" : body.format,
        imported: parsed.length,
        generate_rules: importedRules.length,
        skipped: 0,
        dry_run: dryRun,
        warnings: [],
      };
      return res;
    }
    case "export": {
      const { view: targetV, sets } = targetView(ctx, user, zone, "viewer");
      const lines = [`$ORIGIN ${zone.name}.`, "$TTL 3600"];
      for (const s of sets.values()) {
        const owner = s.name === "@" ? `${zone.name}.` : `${s.name}.${zone.name}.`;
        const parts: string[] = [];
        if (s.meta?.disabled) parts.push("disabled");
        if (s.meta?.comment) parts.push(`comment: ${s.meta.comment}`);
        const suffix = parts.length > 0 ? ` ; ${parts.join(" ")}` : "";
        for (const rec of s.value.records) {
          lines.push(`${owner}\t${String(s.value.ttl)}\tIN\t${s.type}\t${rec}${suffix}`);
        }
      }
      const ruleMap = targetV ? targetV.generateRules : zone.generateRules;
      for (const r of ruleMap.values()) {
        if (r.disabled) continue;
        lines.push(formatGenerateDirective(r));
      }
      return new Answer(200, `${lines.join("\n")}\n`, {
        "Content-Type": "text/plain; charset=utf-8",
      });
    }
    case "clone": {
      requireManageZone(user, zone);
      requireViewAccess(user, zone, "", "viewer");
      const { target } = ctx.body as CloneZoneInput;
      const targetName = target.trim().toLowerCase().replace(/\.$/, "");
      const problem = nameError(targetName);
      if (problem !== undefined) throw invalid("target", problem);
      if (state.zones.has(targetName)) {
        throw new Failure("zone_exists", `The zone ${targetName} already exists.`, {
          errors: [finding("target", `The zone ${targetName} already exists.`)],
        });
      }
      const cloned = newZone(
        state,
        targetName,
        ["ns1.example.net."],
        "hostmaster.example.net.",
        byWeb(user),
        "primary",
        null,
        zone.tenantId,
      );
      const copyChanges: StoredChange[] = [];
      for (const s of zone.sets.values()) {
        if (s.name === "@" && (s.type === "SOA" || s.type === "NS")) continue;
        copyChanges.push({
          name: s.name,
          type: s.type,
          value: { ttl: s.value.ttl, records: [...s.value.records] },
          ...(s.meta !== undefined ? { meta: { ...s.meta } } : {}),
        });
      }
      if (copyChanges.length > 0) applyBatch(state, cloned, byWeb(user), copyChanges);
      audit(user, "zone.clone", `${zone.name}->${targetName}`);
      return withTag(viewZone(user, cloned), 201);
    }
    case "transfer": {
      requireCapability(user, zone, "manage_transfers");
      requireMatch(ctx, viewZone(user, zone), ownVersion);
      const { transfer } = ctx.body as ZoneTransferChange;
      validateTransferConfig(zone.kind, transfer);
      validateTransferTsigKeys(zone, transfer);
      const ownerCatalog = zone.transfer?.owner_catalog;
      const catalogUid = zone.transfer?.catalog_uid;
      let next: ZoneTransferConfig | null = transfer === null ? null : structuredClone(transfer);
      if (ownerCatalog !== undefined || catalogUid !== undefined) {
        next = {
          ...(next ?? {}),
          ...(ownerCatalog !== undefined ? { owner_catalog: ownerCatalog } : {}),
          ...(catalogUid !== undefined ? { catalog_uid: catalogUid } : {}),
        };
      }
      zone.transfer = next;
      if (next?.zonemd_validation !== undefined) {
        zone.zonemdStatus = next.zonemd_validation;
      }
      zone.version = record(state, zone, byWeb(user), [changeOf("zone", "changed")]).id;
      audit(user, "zone.transfer", zone.name);
      return withTag(viewZone(user, zone));
    }
    case "transfer-status":
      return new Answer(200, viewTransferStatus(zone), { ETag: `"${zone.version}"` });
    case "resync": {
      requireCapability(user, zone, "manage_transfers");
      if (zone.kind !== "secondary" && zone.kind !== "secondary_catalog") {
        throw new Failure(
          "invalid_request",
          "Only secondary and secondary_catalog zones can be resynchronized.",
          {
            errors: [
              finding(null, "Only secondary and secondary_catalog zones can be resynchronized."),
            ],
          },
        );
      }
      if (zone.disabled) {
        throw new Failure("invalid_request", "Disabled zones cannot be resynchronized.", {
          errors: [finding(null, "Disabled zones cannot be resynchronized.")],
        });
      }
      const now = isoAt(0);
      zone.transferState = "active";
      zone.lastAttempt = now;
      zone.lastRefresh = now;
      zone.nextRefresh = isoAt(hour);
      zone.expireAt = isoAt(7 * day);
      zone.lastError = "";
      zone.zonemdStatus = zone.transfer?.zonemd_validation ?? "disabled";
      zone.updated_at = now;
      audit(user, "zone.resync", zone.name);
      return new Answer(200, viewTransferStatus(zone), { ETag: `"${zone.version}"` });
    }
    case "notify": {
      requireCapability(user, zone, "manage_transfers");
      if (zone.kind === "secondary" || zone.kind === "secondary_catalog") {
        throw new Failure(
          "zone_read_only",
          "Manual NOTIFY applies only to primary and catalog zones.",
        );
      }
      if (zone.disabled) {
        return {
          zone: zone.name,
          sent: 0,
          notify_failed: zone.notifyFailed,
          error: `zone ${zone.name}. is disabled`,
        } satisfies NotifyResult;
      }
      const targets = zone.transfer?.also_notify?.length ?? 0;
      audit(user, "zone.notify", zone.name, `sent=${String(targets)}`);
      return {
        zone: zone.name,
        sent: targets,
        notify_failed: zone.notifyFailed,
      } satisfies NotifyResult;
    }
    case "catalog-members": {
      if (zone.kind !== "catalog") {
        throw new Failure("invalid_request", "Zone is not a catalog producer.", {
          errors: [finding(null, "Zone is not a catalog producer.")],
        });
      }
      if (ctx.method === "GET") {
        const res: CatalogMembers = {
          items:
            scenario.get().responses === "empty" ? [] : zone.catalogMembers.map((m) => ({ ...m })),
          coo: zone.catalogCoo,
        };
        return new Answer(200, res, { ETag: `"${zone.version}"` });
      }
      if (roleIn(user, zone.name) === "viewer") {
        throw new Failure("forbidden", "Your role in this zone does not allow this.");
      }
      requireMatch(ctx, viewZone(user, zone), ownVersion);
      if (ctx.method === "DELETE") {
        const target = (extra ?? "").trim().toLowerCase().replace(/\.$/, "");
        const idx = zone.catalogMembers.findIndex((m) => m.zone.toLowerCase() === target);
        if (idx < 0) throw notFound();
        zone.catalogMembers = zone.catalogMembers.filter((_, i) => i !== idx);
        zone.version = record(state, zone, byWeb(user), [changeOf("zone", "changed")]).id;
        audit(user, "catalog.member.delete", zone.name, target);
        return nothing;
      }
      const body = ctx.body as NewCatalogMember;
      const memberZone = body.zone.trim().toLowerCase().replace(/\.$/, "");
      const badName = nameError(memberZone);
      if (badName !== undefined) throw invalid("zone", badName);
      const group = (body.group ?? "").trim();
      const uid = (body.unique_id ?? "").trim();
      if ("coo" in body) {
        const cooRaw = (body.coo ?? "").trim();
        if (cooRaw === "") {
          zone.catalogCoo = "";
        } else {
          const cooClean = cooRaw.toLowerCase().replace(/\.$/, "");
          const badCoo = nameError(cooClean);
          if (badCoo !== undefined) throw invalid("coo", badCoo);
          zone.catalogCoo = cooClean;
        }
      }
      const existingIdx = zone.catalogMembers.findIndex((m) => m.zone.toLowerCase() === memberZone);
      if (existingIdx >= 0) {
        const prev = zone.catalogMembers[existingIdx];
        if (prev !== undefined) {
          zone.catalogMembers[existingIdx] = {
            unique_id: uid === "" ? prev.unique_id : uid,
            zone: memberZone,
            ...(group !== "" ? { group } : {}),
          };
        }
      } else {
        zone.catalogMembers.push({
          unique_id: uid === "" ? `m${fakeHex(`${zone.name}:${memberZone}`, 16)}` : uid,
          zone: memberZone,
          ...(group !== "" ? { group } : {}),
        });
      }
      zone.version = record(state, zone, byWeb(user), [changeOf("zone", "changed")]).id;
      audit(user, "catalog.member.add", zone.name, memberZone);
      const res: CatalogMembers = {
        items: zone.catalogMembers.map((m) => ({ ...m })),
        coo: zone.catalogCoo,
      };
      return new Answer(200, res, { ETag: `"${zone.version}"` });
    }
    default:
      throw new Failure("route_not_found", "The API has no such path.");
  }
}

function viewTransferStatus(zone: StoredZone): TransferStatus {
  return {
    zone: zone.name,
    kind: zone.kind,
    serial: Math.floor(Date.parse(zone.updated_at) / 1000),
    state: zone.transferState,
    last_refresh: zone.lastRefresh,
    last_attempt: zone.lastAttempt,
    next_refresh: zone.nextRefresh,
    expire_at: zone.expireAt,
    last_error: zone.lastError,
    zonemd_status: zone.zonemdStatus,
    notify_failed: zone.notifyFailed,
    ixfr_diffs: zone.ixfrDiffs,
    ixfr_oldest_serial: zone.ixfrOldestSerial,
    ixfr_newest_serial: zone.ixfrNewestSerial,
    transfer: zone.transfer === null ? null : structuredClone(zone.transfer),
  };
}

function csvCell(value: string): string {
  return /[",\n\r]/.test(value) ? `"${value.replaceAll('"', '""')}"` : value;
}

const allowedTransports = new Set(["udp", "tcp", "dot", "doh", "doh-h3", "doq"]);

function queryLogExport(ctx: Context, user: StoredUser): Answer {
  requireAdministrator(user);
  if (scenario.get().queryLogUnavailable) {
    throw new Failure(
      "log_unavailable",
      "The queries are not logged to a file of this server, so the API cannot read them.",
    );
  }
  const format = ctx.query.get("format") ?? "ndjson";
  if (format !== "ndjson" && format !== "csv") {
    throw new Failure("malformed_request", "format must be ndjson or csv.");
  }
  let zoneFilter = "";
  const rawZone = ctx.query.get("zone");
  if (rawZone !== null) {
    const cleaned = rawZone.trim().toLowerCase().replace(/\.$/, "");
    if (cleaned === "" || nameError(cleaned) !== undefined) {
      throw new Failure("malformed_request", "zone must be a valid DNS name.");
    }
    zoneFilter = cleaned;
  }
  let nameFilter = "";
  const rawName = ctx.query.get("name");
  if (rawName !== null) {
    const cleaned = rawName.trim().toLowerCase().replace(/\.$/, "");
    if (cleaned === "" || nameError(cleaned) !== undefined) {
      throw new Failure("malformed_request", "name must be a valid DNS name.");
    }
    nameFilter = cleaned;
  }
  const rawType = ctx.query.get("type");
  if (rawType !== null && !/^[A-Za-z0-9-]{1,32}$/.test(rawType)) {
    throw new Failure("malformed_request", "type must be a valid DNS record type.");
  }
  const typeFilter = rawType?.toUpperCase() ?? "";
  const rawRcode = ctx.query.get("rcode");
  if (rawRcode !== null && !/^[A-Za-z0-9-]{1,32}$/.test(rawRcode)) {
    throw new Failure("malformed_request", "rcode must be a valid DNS response code.");
  }
  const rcodeFilter = rawRcode?.toUpperCase() ?? "";
  const transportFilter = ctx.query.get("transport") ?? "";
  if (transportFilter !== "" && !allowedTransports.has(transportFilter)) {
    throw new Failure("malformed_request", "transport is not recognized.");
  }
  const since = ctx.query.get("since");
  if (since !== null && !isInstant(since)) {
    throw new Failure("malformed_request", "since must be an RFC 3339 timestamp.");
  }
  const untilParam = ctx.query.get("until");
  if (untilParam !== null && !isInstant(untilParam)) {
    throw new Failure("malformed_request", "until must be an RFC 3339 timestamp.");
  }
  const rawLimit = ctx.query.get("limit");
  let limit = 1000;
  if (rawLimit !== null) {
    if (!/^\d+$/.test(rawLimit)) {
      throw new Failure("malformed_request", "limit must be an integer from 1 to 1000.");
    }
    limit = Number(rawLimit);
    if (limit < 1 || limit > 1000) {
      throw new Failure("malformed_request", "limit must be an integer from 1 to 1000.");
    }
  }
  const sinceMs = since === null ? null : Date.parse(since);
  const untilMs = untilParam === null ? null : Date.parse(untilParam);
  const items = (scenario.get().responses === "empty" ? [] : state.queries)
    .filter((e) => zoneFilter === "" || e.zone === zoneFilter)
    .filter((e) => nameFilter === "" || e.name.toLowerCase() === nameFilter)
    .filter((e) => typeFilter === "" || e.type.toUpperCase() === typeFilter)
    .filter((e) => rcodeFilter === "" || e.rcode.toUpperCase() === rcodeFilter)
    .filter((e) => transportFilter === "" || e.transport === transportFilter)
    .filter((e) => sinceMs === null || Date.parse(e.time) >= sinceMs)
    .filter((e) => untilMs === null || Date.parse(e.time) <= untilMs)
    .slice(0, limit);

  if (format === "csv") {
    const header =
      "time,server,client,port,transport,zone,name,type,rcode,size,duration_us,view,ecs";
    const rows = items.map((e) =>
      [
        e.time,
        e.server,
        e.client,
        String(e.port),
        e.transport,
        e.zone ?? "",
        e.name,
        e.type,
        e.rcode,
        String(e.size),
        String(e.duration_us),
        e.view ?? "",
        e.ecs ?? "",
      ]
        .map(csvCell)
        .join(","),
    );
    return new Answer(200, `${[header, ...rows].join("\n")}\n`, {
      "Content-Type": "text/csv; charset=utf-8",
    });
  }
  const body = items.length === 0 ? "" : `${items.map((e) => JSON.stringify(e)).join("\n")}\n`;
  return new Answer(200, body, {
    "Content-Type": "application/x-ndjson; charset=utf-8",
  });
}

function queryLogEntries(ctx: Context, user: StoredUser) {
  requireAdministrator(user);
  if (scenario.get().queryLogUnavailable) {
    throw new Failure(
      "log_unavailable",
      "The queries are not logged to a file of this server, so the API cannot read them.",
    );
  }
  const rawZone = ctx.query.get("zone");
  let zoneFilter = "";
  if (rawZone !== null) {
    const cleaned = rawZone.trim().toLowerCase().replace(/\.$/, "");
    if (cleaned === "" || nameError(cleaned) !== undefined) {
      throw new Failure("malformed_request", "zone must be a valid DNS name.");
    }
    zoneFilter = cleaned;
  }
  const filtered =
    zoneFilter === "" ? state.queries : state.queries.filter((e) => e.zone === zoneFilter);
  return paginate(filtered, ctx);
}

function logPage<T extends { account: string | null }>(ctx: Context, user: StoredUser, all: T[]) {
  requireAdministrator(user);
  const name = (ctx.query.get("account") ?? "").trim().toLowerCase();
  return paginate(name === "" ? all : all.filter((e) => e.account === name), ctx);
}

function groupLinks(
  groupName: string,
): { zone: StoredZone; view: StoredView | null; position: number }[] {
  const out: { zone: StoredZone; view: StoredView | null; position: number }[] = [];
  for (const zone of state.zones.values()) {
    const pos = zone.recordGroups.indexOf(groupName);
    if (pos >= 0) out.push({ zone, view: null, position: pos });
    for (const view of zone.views.values()) {
      const vpos = view.recordGroups.indexOf(groupName);
      if (vpos >= 0) out.push({ zone, view, position: vpos });
    }
  }
  out.sort((a, b) => {
    const zc = a.zone.name.localeCompare(b.zone.name, "en", { numeric: true });
    if (zc !== 0) return zc;
    const av = a.view?.name ?? "";
    const bv = b.view?.name ?? "";
    return av < bv ? -1 : av > bv ? 1 : 0;
  });
  return out;
}

function viewRecordGroup(user: StoredUser, g: StoredRecordGroup): RecordGroup {
  const inactive = [...g.sets.values()].filter((s) => !viewGroupSetIn(g.sets, s).active).length;
  const links = groupLinks(g.name);
  const visibleCount = user.administrator
    ? links.length
    : links.filter((l) => evalZone(user, l.zone).viewRole(l.view?.name ?? "") !== null).length;
  const gr = groupRoleOf(user, g);
  return {
    name: g.name,
    description: g.description,
    disabled: g.disabled,
    allow_apex_ns: g.allowApexNS,
    rrset_count: g.sets.size,
    inactive_rrset_count: inactive,
    zone_count: visibleCount,
    created_at: g.created_at,
    updated_at: g.updated_at,
    content_version: g.content,
    version: g.version,
    tenant_id: g.tenantId,
    ...(gr !== null ? { role: gr } : {}),
  };
}

function groupRRsetIn(g: StoredRecordGroup, name: string, type: string): GroupRRset | null {
  const set = g.sets.get(setKey(name, type));
  return set === undefined ? null : viewGroupSetIn(g.sets, set);
}

function validateGroupDescriptionText(description: string): void {
  if (description.length > 500 || /[\p{Cc}]/u.test(description)) {
    throw invalid("description", "Must be valid UTF-8 up to 500 bytes without control characters.");
  }
}

function validateGroupPutMeta(c: Extract<GroupChange, { op: "put" }>, index: number | null): void {
  const at = (field: string, detail: string) =>
    new Failure("invalid_request", detail, {
      errors: [{ index, field, name: c.name, type: c.type, detail }],
    });
  if (c.expires_at !== undefined && c.expires_at !== null) {
    if (
      c.expires_at.length > 40 ||
      !c.expires_at.endsWith("Z") ||
      !isInstant(c.expires_at) ||
      /^0001-01-01T00:00:00(\.0+)?Z$/.test(c.expires_at)
    ) {
      throw at("expires_at", "Must be an instant in UTC, such as 2026-01-31T12:00:00Z, or null.");
    }
  }
  if (c.weights && c.weights.length > 0) {
    if (c.type !== "A" && c.type !== "AAAA") {
      throw at("weights", "Weighted round robin supports only A and AAAA.");
    }
    if (c.weights.length !== c.records.length) {
      throw at("weights", "Weights count must match records count.");
    }
    if (c.weights.some((w) => !Number.isInteger(w) || w < 1 || w > 4294967295)) {
      throw at("weights", "Candidate weight must be greater than zero.");
    }
  }
}

function computeGroupImpact(
  user: StoredUser,
  group: StoredRecordGroup,
  simulatedSets: Map<string, StoredGroupSet>,
): { count: number; visible: GroupZoneImpact[] } {
  const links = groupLinks(group.name);
  const visible: GroupZoneImpact[] = [];
  for (const link of links) {
    if (roleIn(user, link.zone.name) === undefined) continue;
    const composed = composeTarget(link.zone, link.view ?? undefined, {
      name: group.name,
      sets: simulatedSets,
    });
    visible.push({
      zone: link.zone.name,
      view: link.view?.name ?? null,
      warnings: composed.warnings,
      problems: [],
    });
  }
  return { count: links.length, visible };
}

function applyGroupChanges(
  ctx: Context,
  user: StoredUser,
  group: StoredRecordGroup,
  changes: GroupChange[],
  singleSet = false,
): GroupEditResult {
  const wanted: StoredGroupChange[] = changes.map((c) => {
    if (c.op === "delete") return { name: c.name, type: c.type, value: null };
    const existing = group.sets.get(setKey(c.name, c.type));
    const prev = existing?.meta ?? {};
    const nextMeta: StoredSetMeta = { ...prev };
    if (c.disabled !== undefined) nextMeta.disabled = c.disabled;
    if (c.comment === null || c.comment === "") delete nextMeta.comment;
    else if (c.comment !== undefined) nextMeta.comment = c.comment;
    if (c.expires_at === null) delete nextMeta.expires_at;
    else if (c.expires_at !== undefined) nextMeta.expires_at = c.expires_at;
    if (c.auto_hints !== undefined) nextMeta.auto_hints = c.auto_hints;
    const explicitWeights =
      c.weights !== undefined && c.weights !== null && c.weights.length > 0 ? c.weights : undefined;
    const canonical = canonicalizeIPChange(c.type, c.records, explicitWeights);
    if (c.weights === null || c.weights?.length === 0) {
      delete nextMeta.weights;
    } else if (canonical.weights !== undefined) {
      nextMeta.weights = canonical.weights;
    } else if (
      nextMeta.weights !== undefined &&
      nextMeta.weights.length !== canonical.records.length
    ) {
      delete nextMeta.weights;
    }
    return {
      name: c.name,
      type: c.type,
      value: { ttl: c.ttl ?? 3600, records: canonical.records },
      merge: c.merge ?? existing?.merge ?? false,
      meta: nextMeta,
    };
  });

  const effectiveChanges: GroupHistoryChange[] = [];
  const effectiveWanted: StoredGroupChange[] = [];
  for (const w of wanted) {
    const existing = group.sets.get(setKey(w.name, w.type));
    const before = existing?.value ?? null;
    const prevMeta = existing?.meta ?? {};
    const prevMerge = existing?.merge ?? false;
    const changed =
      !wasEqual(before, w.value) ||
      (w.value !== null && (prevMerge !== (w.merge ?? false) || !wasEqual(prevMeta, w.meta ?? {})));
    if (changed) {
      effectiveChanges.push(groupChangeOfSet(w.name, w.type, before, w.value));
      effectiveWanted.push(w);
    }
  }

  const checked = checkGroupChanges(group, changes);
  const problems = singleSet
    ? checked.problems.map((p) => ({ ...p, index: null }))
    : checked.problems;

  // Build simulated set collection for impact calculation.
  const simulated = new Map(group.sets);
  const now = isoAt(0);
  for (const w of effectiveWanted) {
    if (w.value === null) simulated.delete(setKey(w.name, w.type));
    else {
      simulated.set(setKey(w.name, w.type), {
        name: w.name,
        type: w.type,
        value: w.value,
        merge: w.merge ?? false,
        ...(w.meta !== undefined ? { meta: w.meta } : {}),
        order: state.order + 1,
        version: group.content,
        updated_at: now,
        updated_by: user.username,
      });
    }
  }
  const impact = computeGroupImpact(user, group, simulated);

  if (ctx.query.get("dry_run") === "true") {
    return {
      batch: null,
      changes: effectiveChanges,
      problems,
      warnings: [],
      impacted_zones_count: impact.count,
      impacted_zones: impact.visible,
      content_version: group.content,
    };
  }
  if (problems.length > 0) {
    throw new Failure(
      checked.code ?? "invalid_request",
      problems[0]?.detail ?? "Invalid record group change.",
      { errors: problems },
    );
  }
  if (effectiveWanted.length === 0) {
    return {
      batch: null,
      changes: [],
      problems: [],
      warnings: [],
      impacted_zones_count: impact.count,
      impacted_zones: impact.visible,
      content_version: group.content,
    };
  }
  const batch = applyGroupBatchState(state, group, byWeb(user), effectiveWanted);
  audit(user, "record_group.batch", group.name, `changes=${String(effectiveWanted.length)}`);
  return {
    batch: batch.id,
    changes: effectiveChanges,
    problems: [],
    warnings: [],
    impacted_zones_count: impact.count,
    impacted_zones: impact.visible,
    content_version: group.content,
  };
}

function interfereGroup(user: StoredUser, group: StoredRecordGroup, changes: GroupChange[]): void {
  const author = user.username === "admin" ? "editor" : "admin";
  const info: BatchInfo = { time: isoAt(0), author, origin: "api", server: "ns2" };
  applyGroupBatchState(
    state,
    group,
    info,
    changes.map((change) => {
      const existing = group.sets.get(setKey(change.name, change.type));
      const ttl = existing?.value.ttl === 900 ? 600 : 900;
      const own = change.op === "put" ? change.records : [];
      return {
        name: change.name,
        type: change.type,
        value: { ttl, records: existing?.value.records ?? own },
        merge: existing?.merge ?? false,
      };
    }),
  );
}

function recordGroupRoutes(
  ctx: Context,
  user: StoredUser,
  name: string | undefined,
  rest: string[],
) {
  if (name === undefined) {
    if (ctx.method === "GET") {
      const search = (ctx.query.get("search") ?? "").trim().toLowerCase();
      const visible = [...state.recordGroups.values()]
        .filter((g) => groupRoleOf(user, g) !== null)
        .filter(
          (g) =>
            search === "" ||
            g.name.toLowerCase().includes(search) ||
            g.description.toLowerCase().includes(search),
        )
        .sort((a, b) => a.name.localeCompare(b.name, "en", { numeric: true }));
      const page = paginateExtended(visible, ctx, { allowAll: true });
      return { ...page, items: page.items.map((g) => viewRecordGroup(user, g)) };
    }
    if (ctx.method === "POST") {
      const body = ctx.body as RecordGroupCreateRequest;
      const tenantId =
        body.tenant_id !== undefined && body.tenant_id !== null && body.tenant_id.trim() !== ""
          ? body.tenant_id.trim()
          : null;
      if (tenantId !== null && !validTenantSlug.test(tenantId)) {
        throw invalid("tenant_id", "Must be a valid tenant slug.");
      }
      if (!user.administrator) {
        if (tenantId === null || !isTenantAdminOf(user, tenantId)) {
          throw new Failure(
            "forbidden",
            "Only administrators or tenant admins can create record groups.",
          );
        }
        const t = state.tenants.get(tenantId);
        if (t !== undefined && t.quotas.max_record_groups > 0) {
          const counts = tenantResourceCounts(t.slug);
          if (counts.groups + 1 > t.quotas.max_record_groups) {
            throw new Failure("quota_exceeded", "Tenant max_record_groups quota exceeded.");
          }
        }
      } else if (tenantId !== null && !state.tenants.has(tenantId)) {
        throw invalid("tenant_id", "There is no tenant with this slug.");
      }
      const cleanName = body.name.trim();
      if (!validGroupName.test(cleanName)) {
        throw invalid(
          "name",
          "Must start with a lowercase letter or digit and contain only lowercase letters, digits, hyphens and underscores.",
        );
      }
      const desc = body.description ?? "";
      validateGroupDescriptionText(desc);
      if (state.recordGroups.has(cleanName)) {
        const detail = "A record group with this name already exists.";
        throw new Failure("name_in_use", detail, { errors: [finding("name", detail)] });
      }
      const now = isoAt(0);
      const ver = nextVersion(state);
      const createdGroup: StoredRecordGroup = {
        name: cleanName,
        description: desc,
        disabled: body.disabled ?? false,
        allowApexNS: body.allow_apex_ns ?? false,
        tenantId,
        created_at: now,
        updated_at: now,
        version: ver,
        content: ver,
        sets: new Map(),
        history: [
          {
            id: ver,
            time: now,
            author: user.username,
            origin: "web",
            server: "ns1",
            changes: [groupChangeOf("created")],
          },
        ],
      };
      state.recordGroups.set(cleanName, createdGroup);
      audit(
        user,
        "record_group.create",
        cleanName,
        `disabled=${String(createdGroup.disabled)} allow_apex_ns=${String(createdGroup.allowApexNS)}`,
      );
      return withTag(viewRecordGroup(user, createdGroup), 201);
    }
    throw new Failure("method_not_allowed", "Method not allowed.");
  }

  const [section, extra, third] = rest;
  if (!validGroupName.test(name)) throw notFound();
  const group = state.recordGroups.get(name);
  if (group === undefined) throw notFound();
  const gr = groupRoleOf(user, group);
  if (gr === null) throw notFound();
  const requireGroupEdit = () => {
    if (gr !== "editor" && gr !== "group_admin") {
      throw new Failure("forbidden", "Your role on this record group only allows reading.");
    }
  };
  const requireGroupAdmin = () => {
    if (gr !== "group_admin") {
      throw new Failure("forbidden", "Only group administrators can change record group settings.");
    }
  };

  switch (section) {
    case undefined: {
      if (ctx.method === "GET") return withTag(viewRecordGroup(user, group));
      requireGroupAdmin();
      requireMatch(ctx, viewRecordGroup(user, group), ownVersion);
      if (ctx.method === "PUT") {
        const body = ctx.body as RecordGroupUpdateRequest;
        if (
          body.description === undefined &&
          body.disabled === undefined &&
          body.allow_apex_ns === undefined &&
          !("tenant_id" in body)
        ) {
          throw invalid(
            "description",
            "At least one field (description, disabled, allow_apex_ns, or tenant_id) must be provided.",
          );
        }
        if ("tenant_id" in body) {
          requireAdministrator(user);
          const tid = body.tenant_id?.trim() ?? "";
          if (tid === "") {
            group.tenantId = null;
          } else {
            if (!validTenantSlug.test(tid) || !state.tenants.has(tid)) {
              throw invalid("tenant_id", "There is no tenant with this slug.");
            }
            group.tenantId = tid;
          }
        }
        if (body.description !== undefined) {
          validateGroupDescriptionText(body.description);
          group.description = body.description;
        }
        if (body.disabled !== undefined) group.disabled = body.disabled;
        if (body.allow_apex_ns !== undefined) group.allowApexNS = body.allow_apex_ns;
        const batch = recordGroupHistory(state, group, byWeb(user), [groupChangeOf("changed")]);
        group.version = batch.id;
        audit(user, "record_group.update", group.name);
        return withTag(viewRecordGroup(user, group));
      }
      if (ctx.method === "DELETE") {
        const force = ctx.query.get("force") === "true";
        const links = groupLinks(group.name);
        if (links.length > 0 && !force) {
          const visible = links
            .filter((l) => evalZone(user, l.zone).viewRole(l.view?.name ?? "") !== null)
            .map((l) => ({ zone: l.zone.name, view: l.view?.name ?? null }));
          const count = user.administrator ? links.length : visible.length;
          throw new Failure(
            "group_in_use",
            `The record group is still attached to ${String(count)} ${count === 1 ? "zone or view" : "zones or views"}.`,
            { zone_count: count, zones: visible },
          );
        }
        if (force) {
          for (const link of links) {
            if (!evalZone(user, link.zone).capabilities.manage_groups_binding) {
              throw new Failure(
                "forbidden",
                "Cannot detach from a zone without manage_groups_binding.",
              );
            }
          }
          for (const link of links) {
            if (link.view !== null) {
              link.view.recordGroups = link.view.recordGroups.filter((g) => g !== group.name);
              link.view.version = nextVersion(state);
            } else {
              link.zone.recordGroups = link.zone.recordGroups.filter((g) => g !== group.name);
              link.zone.version = nextVersion(state);
            }
          }
        }
        state.recordGroups.delete(group.name);
        for (const u of state.users.values()) {
          u.groupPermissions = u.groupPermissions.filter((gp) => gp.group !== group.name);
        }
        audit(user, "record_group.delete", group.name, `force=${String(force)}`);
        return nothing;
      }
      throw new Failure("method_not_allowed", "Method not allowed.");
    }
    case "rrsets": {
      if (extra !== undefined && third !== undefined && rest.length === 3) {
        requireGroupEdit();
        const setName = extra.toLowerCase();
        const setType = canonicalType(third);
        const current = groupRRsetIn(group, setName, setType);
        if (ctx.method === "DELETE") {
          if (current === null) throw notFound();
          requireMatch(ctx, current, ownVersion);
          applyGroupChanges(
            ctx,
            user,
            group,
            [{ op: "delete", name: setName, type: setType, version: current.version }],
            true,
          );
          return nothing;
        }
        if (ctx.method === "PUT") {
          requireMatch(ctx, current, ownVersion);
          const body = ctx.body as GroupRRsetPutRequest;
          const change: Extract<GroupChange, { op: "put" }> = {
            op: "put",
            name: setName,
            type: setType,
            version: current?.version ?? null,
            records: body.records,
            ...(body.ttl !== undefined ? { ttl: body.ttl } : {}),
            ...(body.merge !== undefined ? { merge: body.merge } : {}),
            ...(body.disabled !== undefined ? { disabled: body.disabled } : {}),
            ...(body.comment !== undefined ? { comment: body.comment } : {}),
            ...(body.expires_at !== undefined ? { expires_at: body.expires_at } : {}),
            ...(body.auto_hints !== undefined ? { auto_hints: body.auto_hints } : {}),
            ...(body.weights !== undefined ? { weights: body.weights } : {}),
          };
          validateGroupPutMeta(change, null);
          return withTag(applyGroupChanges(ctx, user, group, [change], true));
        }
        throw new Failure("route_not_found", "The API has no such path.");
      }
      const search = (ctx.query.get("search") ?? "").trim().toLowerCase();
      const type = ctx.query.get("type") ?? "";
      const list = [...group.sets.values()]
        .filter((s) => type === "" || s.type === type)
        .filter(
          (s) =>
            search === "" ||
            s.name.toLowerCase().includes(search) ||
            s.value.records.some((r) => r.toLowerCase().includes(search)) ||
            (s.meta?.comment?.toLowerCase().includes(search) ?? false),
        )
        .sort((a, b) => compareNames(a.name, b.name) || order(a.type) - order(b.type))
        .map((s) => viewGroupSetIn(group.sets, s));
      return paginateExtended(list, ctx, { allowAll: true });
    }
    case "batches": {
      requireGroupEdit();
      const { changes } = ctx.body as GroupBatchRequest;
      if (changes.length < 1 || changes.length > 1000) {
        throw invalid("changes", "A batch has from 1 to 1000 changes.");
      }
      for (const [index, c] of changes.entries()) {
        if (c.op === "put") validateGroupPutMeta(c, index);
      }
      if (scenario.get().conflictNext && ctx.query.get("dry_run") !== "true") {
        scenario.set({ conflictNext: false });
        interfereGroup(user, group, changes);
      }
      const conflicts = changes.flatMap((change, index) => {
        const current = groupRRsetIn(group, change.name, change.type);
        if ((current?.version ?? null) === change.version) return [];
        return [{ index, name: change.name, type: change.type, current }];
      });
      if (conflicts.length > 0) {
        throw new Failure("version_conflict", "Some records changed after you read them.", {
          conflicts,
        });
      }
      return applyGroupChanges(ctx, user, group, changes);
    }
    case "zones": {
      const visible: GroupZoneLink[] = groupLinks(group.name)
        .filter((l) => evalZone(user, l.zone).viewRole(l.view?.name ?? "") !== null)
        .map((l) => ({
          zone: l.zone.name,
          view: l.view?.name ?? null,
          position: l.position,
        }));
      return paginate(visible, ctx);
    }
    case "attach": {
      if (!hasAnyZoneEditor(user)) {
        throw new Failure("forbidden", "You do not have editor access to any zone.");
      }
      const body = ctx.body as GroupAttachRequest;
      if (body.targets.length === 0) {
        throw invalid("targets", "Provide at least one target zone or view.");
      }
      if (
        body.position !== undefined &&
        body.position !== null &&
        (!Number.isInteger(body.position) ||
          body.position < 0 ||
          body.position >= maxGroupsPerTarget)
      ) {
        throw invalid(
          "position",
          `Must be a whole number from 0 to ${String(maxGroupsPerTarget - 1)}.`,
        );
      }
      // Validate all targets before mutating any (atomic).
      const resolvedTargets: { zone: StoredZone; view: StoredView | null }[] = [];
      for (const t of body.targets) {
        const zoneName = t.zone.trim().toLowerCase().replace(/\.$/, "");
        const zone = visibleZone(user, zoneName);
        const viewName = t.view !== undefined && t.view !== null ? t.view.trim() : "";
        requireViewAccess(user, zone, viewName, "editor");
        requireCapability(user, zone, "manage_groups_binding");
        if (zone.kind !== "primary" || zone.aliasOf !== null) {
          throw new Failure(
            "zone_read_only",
            "Record groups can only be attached to primary non-alias zones.",
          );
        }
        let view: StoredView | null = null;
        if (viewName !== "") {
          view = zone.views.get(viewName) ?? null;
          if (view === null) throw notFound();
        }
        const list = view !== null ? view.recordGroups : zone.recordGroups;
        if (list.includes(group.name)) {
          const detail = `Record group "${group.name}" is already attached to ${zone.name}${view ? ` (${view.name})` : ""}.`;
          throw new Failure("duplicate_record_group", detail, {
            errors: [finding("record_groups", detail)],
          });
        }
        if (list.length >= maxGroupsPerTarget) {
          const detail = `At most ${String(maxGroupsPerTarget)} record groups can be attached.`;
          throw new Failure("too_many_record_groups", detail, {
            errors: [finding("record_groups", detail)],
          });
        }
        resolvedTargets.push({ zone, view });
      }
      const batchId = nextVersion(state);
      const outcomes: GroupTargetOutcome[] = [];
      for (const { zone, view } of resolvedTargets) {
        const list = view !== null ? [...view.recordGroups] : [...zone.recordGroups];
        const pos =
          body.position !== undefined && body.position !== null
            ? Math.min(body.position, list.length)
            : list.length;
        list.splice(pos, 0, group.name);
        if (view !== null) {
          view.recordGroups = list;
          view.version = nextVersion(state);
        } else {
          zone.recordGroups = list;
          zone.version = record(state, zone, byWeb(user), [changeOf("zone", "changed")]).id;
        }
        outcomes.push({
          zone: zone.name,
          view: view?.name ?? null,
          record_groups: list,
        });
      }
      audit(user, "record_group.attach", group.name, `targets=${String(outcomes.length)}`);
      return {
        group: group.name,
        batch: batchId,
        targets: outcomes,
      } satisfies GroupLinkResult;
    }
    case "detach": {
      if (!hasAnyZoneEditor(user)) {
        throw new Failure("forbidden", "You do not have editor access to any zone.");
      }
      const body = ctx.body as GroupDetachRequest;
      if (body.targets.length === 0) {
        throw invalid("targets", "Provide at least one target zone or view.");
      }
      const materialize = Boolean(body.materialize);
      const resolvedTargets: { zone: StoredZone; view: StoredView | null }[] = [];
      for (const t of body.targets) {
        const zoneName = t.zone.trim().toLowerCase().replace(/\.$/, "");
        const zone = visibleZone(user, zoneName);
        const viewName = t.view !== undefined && t.view !== null ? t.view.trim() : "";
        requireViewAccess(user, zone, viewName, "editor");
        requireCapability(user, zone, "manage_groups_binding");
        let view: StoredView | null = null;
        if (viewName !== "") {
          view = zone.views.get(viewName) ?? null;
          if (view === null) throw notFound();
        }
        resolvedTargets.push({ zone, view });
      }
      const batchId = nextVersion(state);
      const outcomes: GroupTargetOutcome[] = [];
      for (const { zone, view } of resolvedTargets) {
        if (materialize) {
          const ev = evalZone(user, zone);
          const composed = composeTarget(
            zone,
            view ?? undefined,
            undefined,
            ev.defaultViewRole !== null,
            (g) => canSeeGroup(user, g),
          );
          const targetSets = view !== null ? view.sets : zone.sets;
          const matChanges: StoredChange[] = [];
          for (const entry of composed.entries) {
            if (entry.overridden) continue;
            if (entry.origin === "group" && entry.source_group === group.name) {
              matChanges.push({
                name: entry.name,
                type: entry.type,
                value: { ttl: entry.ttl, records: [...entry.records] },
                meta: {
                  ...(entry.comment ? { comment: entry.comment } : {}),
                  ...(entry.expires_at ? { expires_at: entry.expires_at } : {}),
                  ...(entry.auto_hints ? { auto_hints: true } : {}),
                  ...(entry.weights ? { weights: [...entry.weights] } : {}),
                },
              });
            } else if (
              entry.origin === "direct" &&
              (entry.merged_from?.includes(group.name) ?? false)
            ) {
              const existing = targetSets.get(setKey(entry.name, entry.type));
              if (existing !== undefined) {
                matChanges.push({
                  name: entry.name,
                  type: entry.type,
                  value: { ttl: entry.ttl, records: [...entry.records] },
                  ...(existing.meta !== undefined ? { meta: { ...existing.meta } } : {}),
                });
              }
            }
          }
          if (matChanges.length > 0) {
            applyBatch(state, zone, byWeb(user), matChanges, targetSets, view?.name ?? "");
          }
        }
        const list = (view !== null ? view.recordGroups : zone.recordGroups).filter(
          (g) => g !== group.name,
        );
        if (view !== null) {
          view.recordGroups = list;
          view.version = nextVersion(state);
        } else {
          zone.recordGroups = list;
          zone.version = record(state, zone, byWeb(user), [changeOf("zone", "changed")]).id;
        }
        outcomes.push({
          zone: zone.name,
          view: view?.name ?? null,
          record_groups: list,
        });
      }
      audit(
        user,
        "record_group.detach",
        group.name,
        `targets=${String(outcomes.length)} materialize=${String(materialize)}`,
      );
      return {
        group: group.name,
        batch: batchId,
        materialized: materialize,
        targets: outcomes,
      } satisfies GroupLinkResult;
    }
    case "history": {
      const nameFilter = ctx.query.get("name")?.trim().toLowerCase();
      const typeFilter = ctx.query.get("type");
      const items = group.history.flatMap((batch) => {
        const changes = batch.changes.filter(
          (c) =>
            (nameFilter === undefined || c.name === nameFilter) &&
            (typeFilter === null || c.type === typeFilter),
        );
        return changes.length === 0 ? [] : [{ ...batch, changes }];
      });
      return paginate(items, ctx);
    }
    case "restore": {
      requireGroupEdit();
      const body = ctx.body as RestoreTarget;
      const dryRun = ctx.query.get("dry_run") === "true";
      if (!dryRun) {
        requireMatch(ctx, viewRecordGroup(user, group), (g) => g.content_version);
      }
      const pos = group.history.findIndex((b) => b.id === body.batch);
      const batch = group.history[pos];
      if (batch === undefined) throw notFound();
      const wanted = new Map<string, StoredGroupChange>();
      const want = (c: GroupHistoryChange, value: StoredGroupChange["value"]) => {
        if (c.name !== null && c.type !== null) {
          wanted.set(setKey(c.name, c.type), { name: c.name, type: c.type, value });
        }
      };
      if (body.scope === "instant") {
        for (const later of group.history.slice(0, pos)) {
          for (const c of later.changes.filter((item) => item.applied)) want(c, c.before);
        }
      } else {
        for (const c of batch.changes) {
          if (body.scope === "rrset" && (c.name !== body.name || c.type !== body.type)) continue;
          want(c, body.value === "after" ? c.after : c.before);
        }
        if (wanted.size === 0) throw notFound();
      }
      const asChanges: GroupChange[] = [...wanted.values()].map((w) =>
        w.value === null
          ? { op: "delete", name: w.name, type: w.type, version: "" }
          : { op: "put", name: w.name, type: w.type, version: null, ...w.value },
      );
      return withTag(applyGroupChanges(ctx, user, group, asChanges));
    }
    default:
      throw new Failure("route_not_found", "The API has no such path.");
  }
}

function countEncryptedSecrets(): number {
  let total = state.tls.source === "managed" && state.tls.present ? 1 : 0;
  if (state.tls.pending_csr !== null) total += 1;
  for (const z of state.zones.values()) {
    total += z.dnssec.keys.length + z.tsigKeys.length;
  }
  return total;
}

function keysSummary(user: StoredUser): KeysSummary {
  let dnssecZones = 0;
  let dnssecKeys = 0;
  let dnssecMissing = 0;
  let dnssecLost = 0;
  let tsigAccessible = user.administrator;
  let tsigZones = 0;
  let tsigKeysCount = 0;
  let tsigMissing = 0;
  let tsigExpiringSoon = 0;
  const soonCutoff = Date.now() + 30 * 24 * 60 * 60_000;

  for (const z of state.zones.values()) {
    const ev = evalZone(user, z);
    if (ev.role === undefined) continue;
    if (z.dnssec.keys.length > 0) {
      dnssecZones += 1;
      for (const k of z.dnssec.keys) {
        dnssecKeys += 1;
        if (k.private_status === "lost") dnssecLost += 1;
        else if (k.private_status === "missing") dnssecMissing += 1;
      }
    }
    if (ev.capabilities.manage_tsig) {
      tsigAccessible = true;
      if (z.tsigKeys.length > 0) {
        tsigZones += 1;
        for (const tk of z.tsigKeys) {
          tsigKeysCount += 1;
          if (tk.private_status === "missing") tsigMissing += 1;
          if (tk.expires_at !== null && Date.parse(tk.expires_at) <= soonCutoff) {
            tsigExpiringSoon += 1;
          }
        }
      }
    }
  }

  return {
    dnssec: {
      zones: dnssecZones,
      keys: dnssecKeys,
      missing_private: dnssecMissing,
      lost_private: dnssecLost,
    },
    tsig: {
      accessible: tsigAccessible,
      zones: tsigZones,
      keys: tsigKeysCount,
      missing_private: tsigMissing,
      expiring_soon: tsigExpiringSoon,
    },
    tls: user.administrator
      ? {
          present: state.tls.present,
          source: state.tls.source,
          not_after: state.tls.not_after,
          sha256_fingerprint: state.tls.sha256_fingerprint,
          renewal_failing: state.tls.renewal_failing,
          has_pending_csr: state.tls.pending_csr !== null,
          acme_enabled: Boolean(state.tls.acme?.enabled),
        }
      : null,
    system: user.administrator
      ? {
          master_key_fingerprint: state.systemKeys.masterFingerprint,
          encrypted_secrets: countEncryptedSecrets(),
          backup_key_configured: state.systemKeys.backupKeyConfigured,
          group_secret_configured: state.systemKeys.groupSecretConfigured,
          group_secret_rotating: state.systemKeys.groupSecretHasPrevious,
        }
      : null,
    zone_certificates: computeZoneCertsSummary(user),
    managed_keys: computeManagedKeysSummary(user),
    policy: { ...state.policy },
  };
}

function keysRoutes(ctx: Context, user: StoredUser, section?: string, rest: string[] = []) {
  const [extra, third] = rest;
  if (section === undefined && ctx.method === "GET") {
    return keysSummary(user);
  }
  if (section === "zone-certificates") {
    return globalZoneCertsRoute(ctx, user, rest);
  }
  if (section === "managed") {
    return managedKeysRoute(ctx, user, null, rest);
  }
  if (section === "dnssec" && extra === undefined && ctx.method === "GET") {
    const zoneFilter = (ctx.query.get("zone") ?? "").trim().toLowerCase();
    const items: DnssecKeyInventoryItem[] = [];
    const sortedZones = [...state.zones.values()].sort((a, b) =>
      a.name.localeCompare(b.name, "en", { numeric: true }),
    );
    for (const z of sortedZones) {
      if (evalZone(user, z).role === undefined) continue;
      if (zoneFilter !== "" && z.name.toLowerCase() !== zoneFilter) continue;
      for (const k of z.dnssec.keys) {
        items.push({
          id: k.id,
          zone: z.name,
          key_tag: k.key_tag,
          algorithm: k.algorithm,
          key_bits: k.key_bits,
          role: k.state,
          ds_state: k.ds_state,
          ds_records: [
            {
              key_tag: k.key_tag,
              algorithm: k.algorithm,
              digest_type: 2,
              digest: k.digest,
              use: k.state === "incoming" ? "new" : "current",
              record: `${String(k.key_tag)} ${String(k.algorithm)} 2 ${k.digest}`,
            },
          ],
          dnskey: k.dnskey,
          private_status: k.private_status,
          created_at: k.created_at,
        });
      }
    }
    return paginate(items, ctx);
  }
  if (section === "tsig" && extra === undefined && ctx.method === "GET") {
    const zoneFilter = (ctx.query.get("zone") ?? "").trim().toLowerCase();
    const items: TsigKeyInventoryItem[] = [];
    const sortedZones = [...state.zones.values()].sort((a, b) =>
      a.name.localeCompare(b.name, "en", { numeric: true }),
    );
    for (const z of sortedZones) {
      const ev = evalZone(user, z);
      if (ev.role === undefined || !ev.capabilities.manage_tsig) continue;
      if (zoneFilter !== "" && z.name.toLowerCase() !== zoneFilter) continue;
      for (const k of z.tsigKeys) {
        items.push({
          ...k,
          private_status: k.private_status ?? "present",
          zone: z.name,
        });
      }
    }
    return paginate(items, ctx);
  }
  if (section === "tls") {
    requireAdministrator(user);
    if (extra === undefined && ctx.method === "GET") {
      return state.tls;
    }
    if (extra === "certificate" && third === undefined && ctx.method === "PUT") {
      const body = ctx.body as TlsCertificateInstallRequest;
      const certPem = body.cert_pem.trim();
      if (certPem === "") throw invalid("cert_pem", "Must not be empty.");
      if (!certPem.includes("BEGIN CERTIFICATE")) {
        throw invalid("cert_pem", "Certificate must be in PEM format.");
      }
      const hasKey = typeof body.key_pem === "string" && body.key_pem.trim() !== "";
      if (body.complete_csr && hasKey) {
        throw invalid("complete_csr", "Cannot be combined with key_pem.");
      }
      if (body.complete_csr || !hasKey) {
        if (state.tls.pending_csr === null) {
          throw new Failure("no_pending_csr", "There is no pending CSR on this server.");
        }
        const pending = state.tls.pending_csr;
        state.tls = {
          ...state.tls,
          present: true,
          source: "managed",
          subject: `CN=${pending.common_name}`,
          sans: pending.sans.length > 0 ? pending.sans : [pending.common_name],
          issuer: "CN=Uploaded CA",
          not_before: isoAt(0),
          not_after: isoAt(365 * 24 * 60 * 60_000),
          key_algorithm: pending.key_algorithm,
          key_bits: pending.key_bits,
          sha256_fingerprint: fakeHex(`csr-complete:${nextVersion(state)}:${certPem}`, 64),
          chain_pem: certPem,
          renewal_failing: false,
          last_error: null,
          last_attempt: isoAt(0),
          pending_csr: null,
        };
      } else {
        const keyPem = (body.key_pem ?? "").trim();
        if (!keyPem.includes("BEGIN ")) {
          throw invalid("key_pem", "Private key must be in PEM format.");
        }
        if (keyPem.includes("ENCRYPTED") && (!body.passphrase || body.passphrase === "")) {
          throw invalid("passphrase", "Passphrase is required to decrypt this encrypted PEM key.");
        }
        state.tls = {
          ...state.tls,
          present: true,
          source: "managed",
          subject: "CN=managed.example.net",
          sans: ["managed.example.net", "ns1.example.net"],
          issuer: "CN=Managed CA",
          not_before: isoAt(0),
          not_after: isoAt(365 * 24 * 60 * 60_000),
          key_algorithm: "ecdsa-p256",
          key_bits: 256,
          sha256_fingerprint: fakeHex(`tls-install:${nextVersion(state)}:${certPem}`, 64),
          chain_pem: certPem,
          renewal_failing: false,
          last_error: null,
          last_attempt: isoAt(0),
          pending_csr: null,
        };
      }
      audit(user, "tls.install", "server-tls");
      const resp: TlsCertificateInstallResponse = { tls: state.tls, warnings: [] };
      return resp;
    }
    if (extra === "csr" && third === undefined) {
      if (ctx.method === "POST") {
        const body = ctx.body as TlsCsrRequest;
        const cn = (body.common_name ?? "").trim();
        const sans = (body.sans ?? []).map((s) => s.trim()).filter((s) => s !== "");
        if (cn === "" && sans.length === 0) {
          throw invalid("common_name", "Provide common_name or at least one entry in sans.");
        }
        const alg = body.key_algorithm ?? "ecdsa-p256";
        const bits =
          alg === "ecdsa-p384"
            ? 384
            : alg === "rsa-2048"
              ? 2048
              : alg === "rsa-3072"
                ? 3072
                : alg === "rsa-4096"
                  ? 4096
                  : 256;
        const pending: PendingCsr = {
          common_name: cn !== "" ? cn : (sans[0] ?? "ns1.example.net"),
          sans: sans.length > 0 ? sans : [cn],
          key_algorithm: alg,
          key_bits: bits,
          created_at: isoAt(0),
          csr_pem: syntheticPem(
            ["CERTIFICATE", "REQUEST"],
            `MIICsimulatedCSR${fakeHex(`csr:${cn}:${nextVersion(state)}`, 40)}==`,
          ),
        };
        state.tls = { ...state.tls, pending_csr: pending };
        audit(user, "tls.generate_csr", pending.common_name);
        return new Answer(201, pending);
      }
      if (ctx.method === "DELETE") {
        state.tls = { ...state.tls, pending_csr: null };
        audit(user, "tls.cancel_csr", "server-tls");
        return nothing;
      }
    }
    if (extra === "export" && third === undefined && ctx.method === "POST") {
      requireDownloadReauth();
      const body = ctx.body as TlsKeyExportRequest;
      const requireEnc = state.policy.require_encrypted_export;
      const format = body.format ?? (requireEnc ? "pkcs8_encrypted_pem" : "pkcs8_pem");
      const pass = body.passphrase ?? "";
      if (requireEnc && format !== "pkcs8_encrypted_pem") {
        throw invalid(
          "format",
          "Server policy requires pkcs8_encrypted_pem with a passphrase of at least 12 characters.",
        );
      }
      if (format === "pkcs8_encrypted_pem") {
        if (pass.length < 12) {
          throw invalid(
            "passphrase",
            "Passphrase of at least 12 characters is required for pkcs8_encrypted_pem.",
          );
        }
      } else if (pass !== "") {
        throw invalid("passphrase", "Only applies when format is pkcs8_encrypted_pem.");
      }
      if (body.target === "tls" && !state.tls.present) {
        throw new Failure("tls_not_configured", "No TLS certificate is configured on this server.");
      }
      if (body.target === "acme" && !state.tls.acme?.enabled) {
        throw new Failure(
          "acme_not_configured",
          "ACME automatic certificate management is not configured on this server.",
        );
      }
      const pemWords =
        format === "pkcs8_encrypted_pem" ? ["ENCRYPTED", "PRIVATE", "KEY"] : ["PRIVATE", "KEY"];
      const resp: TlsKeyExportResponse = {
        target: body.target,
        format,
        private_key_pem: syntheticPem(
          pemWords,
          `MIIBsimulated${fakeHex(`tlsexp:${body.target}:${format}`, 40)}==`,
        ),
        chain_pem: body.target === "tls" ? state.tls.chain_pem : null,
      };
      audit(user, "tls.export", body.target, `format=${format}`);
      return new Answer(200, resp, noStoreHeaders);
    }
    if (extra === "acme" && third === "renew" && ctx.method === "POST") {
      if (!state.tls.acme?.enabled) {
        throw new Failure(
          "acme_not_configured",
          "ACME automatic certificate management is not configured on this server.",
        );
      }
      state.tls = {
        ...state.tls,
        present: true,
        source: "acme",
        not_before: isoAt(0),
        not_after: isoAt(90 * 24 * 60 * 60_000),
        sha256_fingerprint: fakeHex(`acme-renew:${nextVersion(state)}`, 64),
        renewal_failing: false,
        last_error: null,
        last_attempt: isoAt(0),
      };
      audit(user, "tls.acme_renew", "acme");
      return state.tls;
    }
    if (extra === "acme" && third === "roll-account-key" && ctx.method === "POST") {
      if (!state.tls.acme?.enabled) {
        throw new Failure(
          "acme_not_configured",
          "ACME automatic certificate management is not configured on this server.",
        );
      }
      const nextThumb = fakeHex(`acme-roll:${nextVersion(state)}`, 32);
      state.tls = {
        ...state.tls,
        acme: { ...state.tls.acme, account_key_thumbprint: nextThumb },
      };
      audit(user, "tls.acme_roll_account_key", "acme");
      const resp: AcmeAccountRollResponse = {
        account_key_thumbprint: nextThumb,
        tls: state.tls,
      };
      return resp;
    }
    throw new Failure("route_not_found", "The API has no such path.");
  }
  if (section === "system") {
    requireAdministrator(user);
    if (extra === undefined && ctx.method === "GET") {
      const peersCurrent = state.servers.filter((s) => !s.self && s.connected).length;
      const resp: SystemKeysStatus = {
        master_key: {
          fingerprint: state.systemKeys.masterFingerprint,
          rotated_at: state.systemKeys.masterRotatedAt,
          encrypted_secrets: countEncryptedSecrets(),
          recent_backup: state.systemKeys.recentBackup,
          last_backup_at: state.systemKeys.lastBackupAt,
        },
        backup_key: {
          configured: state.systemKeys.backupKeyConfigured,
          source: state.systemKeys.backupKeySource,
          fingerprint: state.systemKeys.backupKeyFingerprint,
        },
        group_secret: {
          configured: state.systemKeys.groupSecretConfigured,
          source: state.systemKeys.groupSecretSource,
          has_previous: state.systemKeys.groupSecretHasPrevious,
          peers_current: peersCurrent,
          peers_previous: state.systemKeys.groupSecretHasPrevious ? 1 : 0,
          writable: state.systemKeys.groupSecretWritable,
        },
      };
      return resp;
    }
    if (extra === "generate-secret" && third === undefined && ctx.method === "POST") {
      const seed = nextVersion(state);
      const hex = fakeHex(`gen-secret:${seed}`, 64);
      const base64 = `simulated${fakeHex(`gen-b64:${seed}`, 34)}=`;
      audit(user, "system.generate_secret", "operational-secret");
      const resp: GeneratedSecretResponse = { hex, base64, length_bytes: 32 };
      return new Answer(200, resp, noStoreHeaders);
    }
    if (extra === "rotate-master-key" && third === undefined && ctx.method === "POST") {
      requireReauth();
      const body = ctx.body as MasterKeyRotateRequest;
      if (!body.confirm) {
        throw invalid("confirm", "Must be true to confirm master key rotation.");
      }
      if (body.new_key !== undefined && body.new_key !== null) {
        if (!/^[0-9a-fA-F]{64}$/.test(body.new_key)) {
          throw invalid("new_key", "Must be exactly 64 hexadecimal digits.");
        }
      }
      if (!body.force && !state.systemKeys.recentBackup) {
        throw invalid(
          "force",
          "No recent backup (within 24 hours) was found. Create a backup first or set force to true.",
        );
      }
      const nextFp = fakeHex(`master-rot:${nextVersion(state)}:${body.new_key ?? "auto"}`, 16);
      const rotatedAt = isoAt(0);
      state.systemKeys.masterFingerprint = nextFp;
      state.systemKeys.masterRotatedAt = rotatedAt;
      audit(user, "system.rotate_master_key", "master.key");
      const resp: MasterKeyRotateResponse = {
        fingerprint: nextFp,
        rotated_at: rotatedAt,
        encrypted_secrets: countEncryptedSecrets(),
      };
      return resp;
    }
    throw new Failure("route_not_found", "The API has no such path.");
  }
  throw new Failure("route_not_found", "The API has no such path.");
}

// --- F22 Navigation: /tree, /tree/zone/{zone}, /tree/group/{group}, and /search/records ---

function tldRootOf(zoneName: string): string {
  const labels = zoneName.toLowerCase().replace(/\.$/, "").split(".").filter(Boolean);
  if (labels.length === 0) return ".";
  const last = labels[labels.length - 1] ?? "";
  if (labels.length >= 2 && last === "arpa") {
    const prev = labels[labels.length - 2] ?? "";
    if (prev === "in-addr" || prev === "ip6") return `${prev}.arpa`;
  }
  return last;
}

function parseBoolParam(ctx: Context, key: string, defaultValue: boolean): boolean {
  if (!ctx.query.has(key)) return defaultValue;
  const val = ctx.query.get(key);
  if (val === "true") return true;
  if (val === "false") return false;
  throw new Failure("malformed_request", `The parameter ${key} must be true or false.`);
}

function buildDomainTree(ctx: Context, user: StoredUser): DomainTree {
  const includeDisabled = parseBoolParam(ctx, "include_disabled", true);
  if (scenario.get().responses === "empty") {
    return { tlds: [], record_groups: [], total_zones: 0, total_groups: 0 };
  }

  interface Entry {
    name: string;
    tld: string;
    leaf: TreeZoneLeaf;
  }

  const entries: Entry[] = [];
  for (const z of state.zones.values()) {
    const ev = evalZone(user, z);
    if (ev.role === undefined) continue;
    if (!includeDisabled && z.disabled) continue;
    const compact = viewZoneCompact(user, z);
    const visGroups = includeDisabled
      ? compact.record_groups
      : compact.record_groups.filter((g) => !(state.recordGroups.get(g)?.disabled ?? false));
    entries.push({
      name: z.name.toLowerCase(),
      tld: tldRootOf(z.name),
      leaf: {
        name: compact.name,
        kind: compact.kind,
        role: compact.role,
        dnssec: compact.dnssec,
        disabled: compact.disabled,
        rrset_count: compact.rrset_count,
        generate_rule_count: compact.generate_rule_count,
        record_groups: visGroups,
        default_view_role: compact.default_view_role,
        accessible_views: compact.accessible_views,
        tenant_id: compact.tenant_id,
      },
    });
  }

  entries.sort((a, b) => compareNames(a.name, b.name));
  const byName = new Map<string, number>();
  for (const [i, e] of entries.entries()) byName.set(e.name, i);

  const children: number[][] = entries.map(() => []);
  const rootsByTld = new Map<string, number[]>();
  const countByTld = new Map<string, number>();
  for (const [i, e] of entries.entries()) {
    countByTld.set(e.tld, (countByTld.get(e.tld) ?? 0) + 1);
    const parts = e.name.split(".");
    let parentIdx = -1;
    for (let cut = 1; cut < parts.length; cut++) {
      const candidate = parts.slice(cut).join(".");
      const idx = byName.get(candidate);
      if (idx !== undefined && entries[idx]?.tld === e.tld) {
        parentIdx = idx;
        break;
      }
    }
    if (parentIdx >= 0) {
      children[parentIdx]?.push(i);
    } else {
      const arr = rootsByTld.get(e.tld) ?? [];
      arr.push(i);
      rootsByTld.set(e.tld, arr);
    }
  }

  const materialize = (
    idx: number,
    depth: number,
  ): { node: TreeZoneNode; extra: TreeZoneLeaf[] } => {
    const entry = entries[idx];
    if (entry === undefined) {
      throw new Error("unreachable");
    }
    const kids = children[idx] ?? [];
    if (depth >= 5) {
      const extra: TreeZoneLeaf[] = [];
      for (const c of kids) {
        const sub = materialize(c, depth);
        extra.push(sub.node, ...sub.extra);
      }
      return { node: { ...entry.leaf }, extra };
    }
    const subzones: TreeZoneNode[] = [];
    for (const c of kids) {
      const sub = materialize(c, depth + 1);
      subzones.push(sub.node, ...sub.extra);
    }
    return { node: { ...entry.leaf, subzones }, extra: [] };
  };

  const tlds: TreeTldNode[] = [...rootsByTld.keys()].sort().map((tld) => ({
    tld,
    zone_count: countByTld.get(tld) ?? 0,
    zones: (rootsByTld.get(tld) ?? []).map((idx) => materialize(idx, 1).node),
  }));

  const recordGroups: TreeRecordGroupNode[] = [...state.recordGroups.values()]
    .filter((g) => groupRoleOf(user, g) !== null && (includeDisabled || !g.disabled))
    .sort((a, b) => a.name.localeCompare(b.name, "en", { numeric: true }))
    .map((g) => {
      const role = groupRoleOf(user, g);
      const visibleLinks = groupLinks(g.name).filter((l) => {
        if (evalZone(user, l.zone).viewRole(l.view?.name ?? "") === null) return false;
        return includeDisabled || !l.zone.disabled;
      });
      return {
        name: g.name,
        description: g.description,
        disabled: g.disabled,
        rrset_count: g.sets.size,
        zone_count: visibleLinks.length,
        ...(role !== null ? { role } : {}),
        tenant_id: g.tenantId,
      };
    });

  return {
    tlds,
    record_groups: recordGroups,
    total_zones: entries.length,
    total_groups: recordGroups.length,
  };
}

function toTreeRRsetSummary(set: RRset): TreeRRsetSummary {
  const origin: NavigationOrigin =
    set.origin === "group" ? "group" : set.origin === "template" ? "template" : "direct";
  return {
    type: set.type,
    ttl: set.ttl,
    record_count: set.records.length,
    preview: set.records.slice(0, 3),
    active: set.active,
    disabled: Boolean(set.disabled),
    origin,
    source_group: set.source_group ?? null,
    ...(set.merged_from && set.merged_from.length > 0 ? { merged_from: set.merged_from } : {}),
    overridden: Boolean(set.overridden),
  };
}

function buildZoneTree(ctx: Context, user: StoredUser, zoneName: string): ZoneTree {
  const zone = visibleZone(user, zoneName);
  const ev = evalZone(user, zone);
  const hasView = ctx.query.has("view");
  const rawView = ctx.query.get("view") ?? "";
  let wantDefault = false;
  let reqView = "";
  if (hasView) {
    if (rawView === "@default") wantDefault = true;
    else if (validViewName.test(rawView)) reqView = rawView;
    else {
      throw new Failure(
        "malformed_request",
        "The parameter view must be @default or a valid named view identifier.",
      );
    }
  }

  let prefix = "";
  if (ctx.query.has("prefix")) {
    const rawPrefix = (ctx.query.get("prefix") ?? "").trim().toLowerCase().replace(/\.$/, "");
    if (rawPrefix === "" || rawPrefix.includes("..")) {
      throw new Failure(
        "malformed_request",
        "The parameter prefix must be a valid relative subdomain name.",
      );
    }
    prefix = rawPrefix;
  }

  let depth = 1;
  if (ctx.query.has("depth")) {
    const dText = ctx.query.get("depth") ?? "";
    const dNum = Number(dText);
    if (!/^[1-4]$/.test(dText) || !Number.isInteger(dNum)) {
      throw new Failure("malformed_request", "depth must be from 1 to 4.");
    }
    depth = dNum;
  }

  let limit = 100;
  if (ctx.query.has("limit")) {
    const lText = ctx.query.get("limit") ?? "";
    const lNum = Number(lText);
    if (!/^[1-9]\d{0,3}$/.test(lText) || lNum < 1 || lNum > 1000) {
      throw new Failure("malformed_request", "limit must be from 1 to 1000.");
    }
    limit = lNum;
  }

  const includeInherited = parseBoolParam(ctx, "include_inherited", true);
  const includeDisabled = parseBoolParam(ctx, "include_disabled", true);

  const visibleGroupsOf = (names: string[]) =>
    names.filter(
      (g) =>
        canSeeGroup(user, g) &&
        (includeDisabled || !(state.recordGroups.get(g)?.disabled ?? false)),
    );

  const viewSummaries: TreeViewSummary[] = [];
  if (ev.defaultViewRole !== null) {
    viewSummaries.push({
      name: "@default",
      is_default: true,
      role: ev.defaultViewRole,
      rrset_count: zone.sets.size,
      generate_rule_count: zone.kind === "primary" ? collectZoneGenerateRules(zone, "").length : 0,
      record_groups: visibleGroupsOf(zone.recordGroups),
    });
  }
  const sortedViews = [...zone.views.values()].sort(
    (a, b) => a.priority - b.priority || a.name.localeCompare(b.name),
  );
  for (const v of sortedViews) {
    const vr = ev.viewRole(v.name);
    if (vr === null) continue;
    viewSummaries.push({
      name: v.name,
      is_default: false,
      role: vr,
      priority: v.priority,
      rrset_count: v.sets.size,
      generate_rule_count:
        zone.kind === "primary" ? collectZoneGenerateRules(zone, v.name).length : 0,
      record_groups: visibleGroupsOf(v.recordGroups),
    });
  }

  let expandBranch = false;
  let selectedView = "";
  if (hasView && wantDefault) {
    if (ev.defaultViewRole === null) {
      throw new Failure("view_access_denied", "You do not have access to the default view.");
    }
    expandBranch = true;
    selectedView = "";
  } else if (hasView) {
    if (!zone.views.has(reqView)) throw notFound();
    if (ev.viewRole(reqView) === null) {
      throw new Failure("view_access_denied", "You do not have access to this view.");
    }
    expandBranch = true;
    selectedView = reqView;
  } else if (ev.defaultViewRole !== null) {
    expandBranch = true;
    selectedView = "";
  } else if (ev.accessibleViews.length === 1) {
    expandBranch = true;
    selectedView = ev.accessibleViews[0] ?? "";
  } else if (ctx.query.has("prefix") || ctx.query.has("cursor")) {
    throw new Failure("view_access_denied", "Specify an accessible view.");
  }

  const baseResp: ZoneTree = {
    zone: zone.name,
    kind: zone.kind,
    role: ev.role ?? "viewer",
    dnssec: zone.dnssec.state,
    disabled: zone.disabled,
    default_view_role: ev.defaultViewRole,
    views: viewSummaries,
    linked_groups: [],
    generate_rule_count: 0,
    branch: null,
  };
  if (!expandBranch) return baseResp;

  const targetViewObj = selectedView === "" ? undefined : zone.views.get(selectedView);
  const effectiveSets: RRset[] = includeInherited
    ? composeTarget(zone, targetViewObj, undefined, ev.defaultViewRole !== null, (g) =>
        canSeeGroup(user, g),
      ).entries
    : [...(targetViewObj?.sets ?? zone.sets).values()]
        .sort((a, b) => compareNames(a.name, b.name) || order(a.type) - order(b.type))
        .flatMap((s) => viewRRsetIn(zone, targetViewObj?.sets ?? zone.sets, s.name, s.type) ?? []);

  const filteredSets = effectiveSets.filter((s) => includeDisabled || !s.disabled);
  const linkedGroups = visibleGroupsOf(
    targetViewObj !== undefined ? targetViewObj.recordGroups : zone.recordGroups,
  );
  const genCount =
    zone.kind === "primary" ? collectZoneGenerateRules(zone, selectedView).length : 0;

  interface TrieNode {
    label: string;
    rel: string;
    records: TreeRRsetSummary[];
    children: Map<string, TrieNode>;
  }
  const root: TrieNode = { label: "", rel: "@", records: [], children: new Map() };
  for (const s of filteredSets) {
    const summary = toTreeRRsetSummary(s);
    const rel = s.name.toLowerCase();
    if (rel === "@") {
      root.records.push(summary);
      continue;
    }
    const labels = rel.split(".").reverse();
    let cur = root;
    const acc: string[] = [];
    for (const lbl of labels) {
      acc.unshift(lbl);
      const relPath = acc.join(".");
      let child = cur.children.get(lbl);
      if (child === undefined) {
        child = { label: lbl, rel: relPath, records: [], children: new Map() };
        cur.children.set(lbl, child);
      }
      cur = child;
    }
    cur.records.push(summary);
  }

  let anchor: TrieNode | undefined = root;
  if (prefix !== "" && prefix !== "@") {
    for (const lbl of prefix.split(".").reverse()) {
      anchor = anchor?.children.get(lbl);
    }
  }

  const countSubtree = (n: TrieNode): { total: number; own: number; group: number } => {
    let total = n.records.length;
    let own = n.records.filter((r) => r.origin === "direct").length;
    let group = n.records.filter((r) => r.origin === "group").length;
    for (const c of n.children.values()) {
      const sub = countSubtree(c);
      total += sub.total;
      own += sub.own;
      group += sub.group;
    }
    return { total, own, group };
  };

  const toNode = (n: TrieNode, remainingDepth: number): ZoneTreeNode => {
    const counts = countSubtree(n);
    const sortedKids = [...n.children.values()].sort((a, b) =>
      a.label.localeCompare(b.label, "en", { numeric: true }),
    );
    let kids: ZoneTreeNode[] | undefined;
    let nextCur: string | null = null;
    if (remainingDepth > 1 && sortedKids.length > 0) {
      const slice = sortedKids.slice(0, limit);
      kids = slice.map((c) => toNode(c, remainingDepth - 1));
      if (sortedKids.length > limit) nextCur = String(limit);
    }
    return {
      label: n.label,
      relative_name: n.rel,
      fqdn: `${n.rel}.${zone.name}`,
      has_children: sortedKids.length > 0,
      child_count: sortedKids.length,
      rrset_count: counts.total,
      own_rrset_count: counts.own,
      group_rrset_count: counts.group,
      records: n.records,
      ...(kids !== undefined ? { children: kids } : {}),
      next_cursor: nextCur,
    };
  };

  const start = ctx.query.has("cursor") ? Number(ctx.query.get("cursor") ?? "0") : 0;
  if (!Number.isInteger(start) || start < 0) {
    throw new Failure("invalid_cursor", "The cursor is not of this list. Read it from the start.");
  }

  const allChildren =
    anchor === undefined || prefix === "@"
      ? []
      : [...anchor.children.values()].sort((a, b) =>
          a.label.localeCompare(b.label, "en", { numeric: true }),
        );
  const pageKids = allChildren.slice(start, start + limit).map((c) => toNode(c, depth));
  const nextCursor = start + limit < allChildren.length ? String(start + limit) : null;

  const branch: ZoneTreeBranch = {
    view: selectedView === "" ? null : selectedView,
    prefix: prefix === "@" ? "@" : prefix,
    disabled: zone.disabled,
    total_children: allChildren.length,
    next_cursor: nextCursor,
    children: pageKids,
    records: anchor?.records ?? [],
    generate_rule_count: genCount,
    linked_groups: linkedGroups,
  };

  return {
    ...baseResp,
    linked_groups: linkedGroups,
    generate_rule_count: genCount,
    branch,
  };
}

function buildGroupTree(ctx: Context, user: StoredUser, groupName: string): GroupTree {
  if (!validGroupName.test(groupName)) throw notFound();
  const group = state.recordGroups.get(groupName);
  if (group === undefined || groupRoleOf(user, group) === null) throw notFound();
  const includeDisabled = parseBoolParam(ctx, "include_disabled", true);

  let limit = 100;
  if (ctx.query.has("limit")) {
    const lText = ctx.query.get("limit") ?? "";
    const lNum = Number(lText);
    if (!/^[1-9]\d{0,3}$/.test(lText) || lNum < 1 || lNum > 1000) {
      throw new Failure("malformed_request", "limit must be from 1 to 1000.");
    }
    limit = lNum;
  }
  const start = ctx.query.has("cursor") ? Number(ctx.query.get("cursor") ?? "0") : 0;
  if (!Number.isInteger(start) || start < 0) {
    throw new Failure("invalid_cursor", "The cursor is not of this list. Read it from the start.");
  }

  const allRecords: GroupTreeRecord[] =
    !includeDisabled && group.disabled
      ? []
      : [...group.sets.values()]
          .filter((s) => includeDisabled || !s.meta?.disabled)
          .sort((a, b) => compareNames(a.name, b.name) || order(a.type) - order(b.type))
          .map((s) => {
            const view = viewGroupSetIn(group.sets, s);
            return {
              name: view.name,
              type: view.type,
              ttl: view.ttl,
              records: view.records,
              merge: view.merge,
              disabled: view.disabled || group.disabled,
              active: view.active,
            };
          });

  const records = allRecords.slice(start, start + limit);
  const nextCursor = start + limit < allRecords.length ? String(start + limit) : null;

  const linkedZones: GroupZoneLink[] = groupLinks(group.name)
    .filter((l) => {
      if (evalZone(user, l.zone).viewRole(l.view?.name ?? "") === null) return false;
      return includeDisabled || !l.zone.disabled;
    })
    .map((l) => ({
      zone: l.zone.name,
      view: l.view?.name ?? null,
      position: l.position,
    }));

  const groupView = { ...viewRecordGroup(user, group), zone_count: linkedZones.length };
  return {
    group: groupView,
    records,
    total_records: allRecords.length,
    next_cursor: nextCursor,
    linked_zones: linkedZones,
  };
}

function treeRoutes(ctx: Context, user: StoredUser, section: string | undefined, rest: string[]) {
  if (ctx.method !== "GET") throw new Failure("method_not_allowed", "Method not allowed.");
  if (section === undefined && rest.length === 0) {
    return buildDomainTree(ctx, user);
  }
  if (section === "zone" && rest.length === 1 && rest[0] !== undefined) {
    return buildZoneTree(ctx, user, rest[0]);
  }
  if (section === "group" && rest.length === 1 && rest[0] !== undefined) {
    return buildGroupTree(ctx, user, rest[0]);
  }
  throw new Failure("route_not_found", "The API has no such path.");
}

function compileSearchMatcher(
  q: string,
  mode: SearchMatchMode,
): {
  effectiveMode: SearchMatchMode;
  test: (candidate: string) => { hit: boolean; exact: boolean };
} {
  let effectiveMode = mode;
  let pattern = q;
  if (mode === "auto") {
    if (q.length >= 2 && q.startsWith("/") && q.endsWith("/")) {
      effectiveMode = "regex";
      pattern = q.slice(1, -1);
    } else if (q.includes("*") || q.includes("?")) {
      effectiveMode = "wildcard";
    }
  }

  if (effectiveMode === "regex") {
    // Reject PCRE-only lookaround/backreference constructs rejected by Go RE2.
    if (/\(\?[=!<]|\\[1-9]/.test(pattern)) {
      throw new Failure("invalid_regex", "The regular expression is not valid RE2 syntax.");
    }
    let caseSensitive = false;
    let body = pattern;
    if (body.startsWith("(?-i)")) {
      caseSensitive = true;
      body = body.slice(5);
    }
    let re: RegExp;
    try {
      re = new RegExp(body, caseSensitive ? "" : "i");
    } catch {
      throw new Failure("invalid_regex", "The regular expression is not valid RE2 syntax.");
    }
    return {
      effectiveMode,
      test: (candidate) => ({ hit: re.test(candidate), exact: false }),
    };
  }

  if (effectiveMode === "wildcard") {
    const escaped = pattern
      .replace(/[.+^${}()|[\]\\]/g, "\\$&")
      .replaceAll("*", ".*")
      .replaceAll("?", ".");
    const re = new RegExp(`^${escaped}$`, "i");
    return {
      effectiveMode,
      test: (candidate) => ({ hit: re.test(candidate), exact: false }),
    };
  }

  const needle = pattern.toLowerCase().replace(/\.$/, "");
  if (effectiveMode === "exact") {
    return {
      effectiveMode,
      test: (candidate) => {
        const norm = candidate.toLowerCase().replace(/\.$/, "");
        return { hit: norm === needle, exact: norm === needle };
      },
    };
  }

  if (effectiveMode === "substring") {
    return {
      effectiveMode,
      test: (candidate) => {
        const norm = candidate.toLowerCase();
        return { hit: norm.includes(needle), exact: false };
      },
    };
  }

  // auto: exact match prioritized + substring fallback.
  return {
    effectiveMode: "auto",
    test: (candidate) => {
      const norm = candidate.toLowerCase().replace(/\.$/, "");
      if (norm === needle) return { hit: true, exact: true };
      return { hit: norm.includes(needle), exact: false };
    },
  };
}

function searchRecordsRoute(ctx: Context, user: StoredUser): SearchRecordsPage {
  if (!ctx.query.has("q")) {
    throw new Failure("malformed_request", "The parameter q is required.");
  }
  const q = ctx.query.get("q") ?? "";
  if (q === "" || Array.from(q).length > 255) {
    throw new Failure("malformed_request", "q must have from 1 to 255 characters.");
  }

  const matchParam = (ctx.query.get("match") ?? "auto") as SearchMatchMode;
  if (!["auto", "exact", "substring", "wildcard", "regex"].includes(matchParam)) {
    throw new Failure(
      "malformed_request",
      "match must be one of: auto, exact, substring, wildcard, regex.",
    );
  }
  const scopeParam = (ctx.query.get("scope") ?? "name") as SearchScope;
  if (!["name", "value", "both"].includes(scopeParam)) {
    throw new Failure("malformed_request", "scope must be one of: name, value, both.");
  }
  const sourceParam = (ctx.query.get("source") ?? "all") as SearchSource;
  if (!["all", "direct", "group", "generate"].includes(sourceParam)) {
    throw new Failure("malformed_request", "source must be one of: all, direct, group, generate.");
  }

  const typeFilter = ctx.query.has("type") ? canonicalType(ctx.query.get("type") ?? "") : "";
  const zoneFilter = ctx.query.has("zone")
    ? (ctx.query.get("zone") ?? "").trim().toLowerCase().replace(/\.$/, "")
    : null;
  const hasViewFilter = ctx.query.has("view");
  const rawViewFilter = ctx.query.get("view") ?? "";
  let wantDefaultView = false;
  let wantNamedView = "";
  if (hasViewFilter) {
    if (rawViewFilter === "@default") wantDefaultView = true;
    else if (validViewName.test(rawViewFilter)) wantNamedView = rawViewFilter;
    else {
      throw new Failure(
        "malformed_request",
        "The parameter view must be @default or a valid named view identifier.",
      );
    }
  }
  const includeDisabled = parseBoolParam(ctx, "include_disabled", true);

  const matcher = compileSearchMatcher(q, matchParam);

  if (scenario.get().responses === "empty") {
    const emptyPage = paginateExtended<SearchRecordMatch>([], ctx, {
      defaultLimit: 50,
      maxLimit: 500,
      allowAll: false,
    });
    return {
      ...emptyPage,
      total_count: 0,
      truncated: false,
      effective_match_mode: matcher.effectiveMode,
    };
  }

  const evaluateMatch = (
    nameCandidate: string,
    values: string[],
  ): { hit: boolean; exact: boolean; matchedOn: "name" | "value" | "both" } => {
    const nameRes =
      scopeParam === "name" || scopeParam === "both"
        ? matcher.test(nameCandidate)
        : { hit: false, exact: false };
    let valueHit = false;
    let valueExact = false;
    if (scopeParam === "value" || scopeParam === "both") {
      for (const v of values) {
        const vr = matcher.test(v);
        if (vr.hit) {
          valueHit = true;
          if (vr.exact) valueExact = true;
        }
      }
    }
    if (!nameRes.hit && !valueHit) return { hit: false, exact: false, matchedOn: "name" };
    return {
      hit: true,
      exact: nameRes.exact || valueExact,
      matchedOn: nameRes.hit && valueHit ? "both" : nameRes.hit ? "name" : "value",
    };
  };

  const results: SearchRecordMatch[] = [];
  const seenKeys = new Set<string>();

  const matchedZone = zoneFilter !== null ? state.zones.get(zoneFilter) : undefined;
  const candidateZones =
    zoneFilter !== null
      ? matchedZone !== undefined
        ? [matchedZone]
        : []
      : [...state.zones.values()].sort((a, b) => compareNames(a.name, b.name));

  const trimmedQ = q.trim().toLowerCase().replace(/\.$/, "");
  const qAsIP =
    parseIPv4(trimmedQ) !== undefined || parseIPv6(trimmedQ) !== undefined
      ? reverseNameOfIP(trimmedQ)
      : undefined;

  for (const z of candidateZones) {
    const ev = evalZone(user, z);
    if (ev.role === undefined) continue;
    if (!includeDisabled && z.disabled) continue;

    const viewsToScan: { viewName: string; viewObj: StoredView | undefined }[] = [];
    if (!hasViewFilter) {
      if (ev.defaultViewRole !== null) viewsToScan.push({ viewName: "", viewObj: undefined });
      for (const vn of ev.accessibleViews) {
        const vo = z.views.get(vn);
        if (vo !== undefined) viewsToScan.push({ viewName: vn, viewObj: vo });
      }
    } else if (wantDefaultView) {
      if (ev.defaultViewRole !== null) viewsToScan.push({ viewName: "", viewObj: undefined });
    } else if (ev.accessibleViews.includes(wantNamedView)) {
      const vo = z.views.get(wantNamedView);
      if (vo !== undefined) viewsToScan.push({ viewName: wantNamedView, viewObj: vo });
    }

    for (const { viewName, viewObj } of viewsToScan) {
      if (sourceParam !== "generate") {
        const composed = composeTarget(z, viewObj, undefined, ev.defaultViewRole !== null, (g) =>
          canSeeGroup(user, g),
        );
        for (const s of composed.entries) {
          if (typeFilter !== "" && s.type !== typeFilter) continue;
          const isDisabled = Boolean(s.disabled) || z.disabled;
          if (!includeDisabled && isDisabled) continue;
          const origin: NavigationOrigin =
            s.origin === "group" ? "group" : s.origin === "template" ? "template" : "direct";
          if (sourceParam === "direct" && origin !== "direct") continue;
          if (sourceParam === "group" && origin !== "group") continue;

          const fqdn = s.name === "@" ? z.name : `${s.name}.${z.name}`;
          const m = evaluateMatch(fqdn, s.records);
          if (!m.hit) continue;

          const dedup = `${z.name}\0${viewName}\0${s.name}\0${s.type}\0${origin}\0${s.source_group ?? ""}`;
          seenKeys.add(`${z.name}\0${viewName}\0${s.name}\0${s.type}`);
          if (seenKeys.has(dedup)) continue;
          seenKeys.add(dedup);

          results.push({
            kind: "zone_record",
            fqdn,
            name: s.name,
            type: s.type,
            ttl: s.ttl,
            records: s.records,
            zone: z.name,
            view: viewName === "" ? null : viewName,
            origin,
            source_group: s.source_group ?? null,
            ...(s.merged_from && s.merged_from.length > 0 ? { merged_from: s.merged_from } : {}),
            overridden: Boolean(s.overridden),
            generate_rule_id: null,
            active: s.active,
            disabled: isDisabled,
            ...(m.exact ? { exact_match: true } : {}),
            matched_on: m.matchedOn,
          });
        }
      }

      // Dynamic $GENERATE O(1) lookup for concrete FQDN or IP queries.
      if (
        z.kind === "primary" &&
        (sourceParam === "all" || sourceParam === "generate") &&
        (matcher.effectiveMode === "auto" || matcher.effectiveMode === "exact")
      ) {
        const genEntries = collectZoneGenerateRules(z, viewName);
        if (genEntries.length > 0) {
          const tryGenQname = (candidateQname: string, matchedOn: "name" | "value") => {
            if (candidateQname !== z.name && !candidateQname.endsWith(`.${z.name}`)) {
              return;
            }
            const preview = evalPreviewSingleZone(
              z,
              viewName,
              candidateQname,
              typeFilter,
              genEntries,
              user,
              false,
            );
            if (preview.source !== "generate" || preview.rrsets.length === 0) return;
            for (const rr of preview.rrsets) {
              if (typeFilter !== "" && rr.type !== typeFilter) continue;
              const fqdnClean = rr.name.replace(/\.$/, "");
              const rel = relative(fqdnClean, z.name) ?? "@";
              if (seenKeys.has(`${z.name}\0${viewName}\0${rel}\0${rr.type}`)) continue;
              seenKeys.add(`${z.name}\0${viewName}\0${rel}\0${rr.type}`);
              results.push({
                kind: "zone_record",
                fqdn: fqdnClean,
                name: rel,
                type: rr.type,
                ttl: rr.ttl,
                records: rr.records,
                zone: z.name,
                view: viewName === "" ? null : viewName,
                origin: "generate",
                source_group: null,
                overridden: false,
                generate_rule_id: preview.matched_rule_id ?? null,
                ...(preview.inherited_pair ? { inherited_pair: true } : {}),
                active: true,
                disabled: z.disabled,
                exact_match: true,
                matched_on: matchedOn,
              });
            }
          };

          if (scopeParam !== "value" && trimmedQ !== "" && !trimmedQ.includes(" ")) {
            tryGenQname(trimmedQ, "name");
          }
          if (scopeParam !== "name" && qAsIP !== undefined) {
            tryGenQname(qAsIP.name.replace(/\.$/, ""), "value");
          }
        }
      }
    }
  }

  // Record Group definitions (only when zone and view filters are absent).
  if (zoneFilter === null && !hasViewFilter && (sourceParam === "all" || sourceParam === "group")) {
    const groups = [...state.recordGroups.values()].sort((a, b) =>
      a.name.localeCompare(b.name, "en", { numeric: true }),
    );
    for (const g of groups) {
      if (groupRoleOf(user, g) === null) continue;
      if (!includeDisabled && g.disabled) continue;
      for (const s of g.sets.values()) {
        if (typeFilter !== "" && s.type !== typeFilter) continue;
        const isDisabled = Boolean(s.meta?.disabled) || g.disabled;
        if (!includeDisabled && isDisabled) continue;
        const m = evaluateMatch(s.name, s.value.records);
        if (!m.hit) continue;
        const gv = viewGroupSetIn(g.sets, s);
        results.push({
          kind: "group_record",
          fqdn: null,
          name: gv.name,
          type: gv.type,
          ttl: gv.ttl,
          records: gv.records,
          zone: null,
          view: null,
          origin: "group",
          source_group: g.name,
          overridden: false,
          generate_rule_id: null,
          active: gv.active,
          disabled: isDisabled,
          ...(m.exact ? { exact_match: true } : {}),
          matched_on: m.matchedOn,
        });
      }
    }
  }

  // Prioritize exact matches first, then deterministic canonical order.
  results.sort((a, b) => {
    const ea = a.exact_match ? 0 : 1;
    const eb = b.exact_match ? 0 : 1;
    if (ea !== eb) return ea - eb;
    const fa = a.fqdn ?? `${a.source_group ?? ""}:${a.name}`;
    const fb = b.fqdn ?? `${b.source_group ?? ""}:${b.name}`;
    return compareNames(fa, fb) || order(a.type) - order(b.type);
  });

  const paged = paginateExtended(results, ctx, {
    defaultLimit: 50,
    maxLimit: 500,
    allowAll: false,
  });
  return {
    ...paged,
    total_count: results.length,
    truncated: false,
    effective_match_mode: matcher.effectiveMode,
  };
}

// --- F23 Zone Certificates & Managed Keys Mock Handlers ---

const validSlugRe = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const validCertIdRe = /^[a-z0-9][a-z0-9_.-]{0,127}$/;

function isZoneDns01Active(zone: StoredZone): boolean {
  const def = state.zoneCerts.get(zoneCertStorageKey(zone.name, "default"));
  return Boolean(def && (def.dns01_enabled || (def.enabled && def.mode === "acme")));
}

function ensureDefaultManagedKey(zoneName: string, algorithm = "ecdsa-p384"): StoredManagedKey {
  const storageKey = managedKeyStorageKey(zoneName, "default");
  const existing = state.managedKeys.get(storageKey);
  if (existing) return existing;
  const info = lookupAlgorithm(algorithm) ?? {
    algorithm: "ecdsa-p384",
    family: "ECDSA",
    key_bits: 384,
    can_sign: true,
    post_quantum: false,
    hybrid: false,
    rfc: "RFC 5480",
  };
  const now = isoAt(0);
  const v1: StoredManagedKeyVersion = {
    version: 1,
    algorithm: info.algorithm,
    key_bits: info.key_bits,
    status: "active",
    public_key_pem: syntheticPem(
      ["PUBLIC", "KEY"],
      `MFkw${fakeHex(`${zoneName}:default:v1:pub`, 32)}==`,
    ),
    private_key_pem: syntheticPem(
      ["PRIVATE", "KEY"],
      `MIIB${fakeHex(`${zoneName}:default:v1:priv`, 32)}==`,
    ),
    public_key_sha256: fakeHex(`${zoneName}:default:v1:pub`, 64),
    private_key_sha256: fakeHex(`${zoneName}:default:v1:priv`, 64),
    imported: false,
    private_missing: false,
    rotation_reason: null,
    created_at: now,
    activated_at: now,
    replaced_at: null,
    compromised_at: null,
  };
  const created: StoredManagedKey = {
    zone: zoneName,
    key_id: "default",
    algorithm: info.algorithm,
    key_bits: info.key_bits,
    usage: "tls",
    description: `Primary TLS key for ${zoneName}`,
    current_version: 1,
    rotate_on_renew: false,
    bindings: [`${zoneName}:default`],
    owner_record: null,
    created_at: now,
    updated_at: now,
    last_rotated_at: null,
    last_rotation_reason: null,
    version: nextVersion(state),
    versions: [v1],
  };
  state.managedKeys.set(storageKey, created);
  return created;
}

function syncRecordCertsFromChanges(zone: StoredZone, changes: Change[]): void {
  if (!isZoneDns01Active(zone) || zone.kind !== "primary" || isReverseZoneName(zone.name)) return;
  for (const c of changes) {
    if (c.op !== "put" || !CERT_ELIGIBLE_RECORD_TYPES.has(c.type)) continue;
    if (c.name === "@" || c.name.startsWith("*")) continue;
    const fqdn = absolute(c.name, zone.name).replace(/\.$/, "");
    const certId = c.name.toLowerCase().replace(/[^a-z0-9_.-]/g, "-");
    const sk = zoneCertStorageKey(zone.name, certId);
    const existing = state.zoneCerts.get(sk);
    if (c.auto_certificate === true) {
      const now = isoAt(0);
      if (existing) {
        existing.enabled = true;
        existing.status = existing.current_version > 0 ? "active" : "issuing";
        if (c.certificate_key_id) existing.key_id = c.certificate_key_id;
        if (c.certificate_profile) existing.profile = c.certificate_profile;
        if (c.certificate_extra_sans) existing.extra_sans = [...c.certificate_extra_sans];
        existing.sans = [fqdn, ...existing.extra_sans];
        existing.updated_at = now;
        existing.version = nextVersion(state);
      } else {
        const prof = c.certificate_profile ?? "letsencrypt";
        const keyId = c.certificate_key_id ?? "default";
        const key = ensureDefaultManagedKey(zone.name);
        const sans = [fqdn, ...(c.certificate_extra_sans ?? [])];
        const v1 = buildZoneCertVersion(`${zone.name}-${certId}`, 1, {
          mode: "acme",
          profile: prof,
          acme_profile: null,
          key_id: keyId,
          key_is_global: false,
          key_version: key.current_version,
          key_algorithm: key.algorithm,
          sans,
          issuer: "CN=Simulated Let's Encrypt E6",
          not_before: now,
          not_after: isoAt(90 * day),
          issued_at: now,
        });
        state.zoneCerts.set(sk, {
          zone: zone.name,
          cert_id: certId,
          scope: "record",
          record_name: fqdn,
          mode: "acme",
          enabled: true,
          dns01_enabled: true,
          profile: prof,
          acme_profile: null,
          include_apex: false,
          include_wildcard: false,
          extra_sans: [...(c.certificate_extra_sans ?? [])],
          key_id: keyId,
          key_is_global: false,
          key_version: key.current_version,
          key_algorithm: key.algorithm,
          rotate_on_renew: false,
          status: "active",
          current_version: 1,
          sans,
          issuer: v1.issuer,
          serial: v1.serial,
          not_before: v1.not_before,
          not_after: v1.not_after,
          hashes: v1.hashes,
          etag: v1.etag,
          last_error: null,
          last_error_code: null,
          failure_count: 0,
          last_attempt_at: now,
          next_attempt_at: isoAt(60 * day),
          ari_window: null,
          created_at: now,
          updated_at: now,
          version: nextVersion(state),
          history: [v1],
        });
      }
    } else if (c.auto_certificate === false && existing) {
      existing.enabled = false;
      existing.status = "disabled";
      existing.updated_at = isoAt(0);
      existing.version = nextVersion(state);
    }
  }
}

function viewZoneCert(c: StoredZoneCertificate): ZoneCertificate {
  return {
    zone: c.zone,
    cert_id: c.cert_id,
    scope: c.scope,
    record_name: c.record_name,
    mode: c.mode,
    enabled: c.enabled,
    dns01_enabled: c.dns01_enabled,
    profile: c.profile,
    acme_profile: c.acme_profile,
    include_apex: c.include_apex,
    include_wildcard: c.include_wildcard,
    ...(c.extra_sans.length > 0 ? { extra_sans: [...c.extra_sans] } : {}),
    key_id: c.key_id,
    key_is_global: c.key_is_global,
    key_version: c.key_version,
    key_algorithm: c.key_algorithm,
    rotate_on_renew: c.rotate_on_renew,
    status: c.status,
    current_version: c.current_version,
    sans: [...c.sans],
    issuer: c.issuer,
    serial: c.serial,
    not_before: c.not_before,
    not_after: c.not_after,
    hashes: c.hashes ? { ...c.hashes } : null,
    etag: c.etag,
    last_error: c.last_error,
    last_error_code: c.last_error_code,
    failure_count: c.failure_count,
    last_attempt_at: c.last_attempt_at,
    next_attempt_at: c.next_attempt_at,
    ari_window: c.ari_window ? { ...c.ari_window } : null,
    created_at: c.created_at,
    updated_at: c.updated_at,
    version: c.version,
  };
}

function defaultDisabledCert(zoneName: string): ZoneCertificate {
  return {
    zone: zoneName,
    cert_id: "default",
    scope: "zone",
    record_name: null,
    mode: "acme",
    enabled: false,
    dns01_enabled: false,
    profile: "letsencrypt",
    acme_profile: null,
    include_apex: true,
    include_wildcard: true,
    key_id: null,
    key_is_global: false,
    key_version: 0,
    key_algorithm: null,
    rotate_on_renew: false,
    status: "disabled",
    current_version: 0,
    sans: [zoneName, `*.${zoneName}`],
    issuer: null,
    serial: null,
    not_before: null,
    not_after: null,
    hashes: null,
    etag: null,
    last_error: null,
    last_error_code: null,
    failure_count: 0,
    last_attempt_at: null,
    next_attempt_at: null,
    ari_window: null,
    created_at: null,
    updated_at: null,
    version: null,
  };
}

function viewCertVersionSummary(
  zoneName: string,
  certId: string,
  v: StoredZoneCertVersion,
): ZoneCertificateVersionSummary {
  return {
    zone: zoneName,
    cert_id: certId,
    version: v.version,
    mode: v.mode,
    profile: v.profile,
    acme_profile: v.acme_profile,
    key_id: v.key_id,
    key_is_global: v.key_is_global,
    key_version: v.key_version,
    key_algorithm: v.key_algorithm,
    sans: [...v.sans],
    issuer: v.issuer,
    serial: v.serial,
    not_before: v.not_before,
    not_after: v.not_after,
    issued_at: v.issued_at,
    replaced_at: v.replaced_at,
    revoked_at: v.revoked_at,
    revocation_reason: v.revocation_reason,
    hashes: { ...v.hashes },
    etag: v.etag,
  };
}

function checkPrivateDownloadExport(ctx: Context): {
  encrypted: boolean;
  pqcFormat: string | null;
} {
  requireDownloadReauth();
  const pqcRaw = ctx.query.get("pqc_format");
  const pqcFormat = pqcRaw && ["seed", "expanded", "both"].includes(pqcRaw) ? pqcRaw : null;
  const encQuery = ctx.query.get("encrypted") === "true";
  const pass = ctx.exportPassphrase ?? "";
  const wantEnc = state.policy.require_encrypted_export || encQuery || pass !== "";
  if (wantEnc && pass.length < 12) {
    throw invalid(
      "passphrase",
      "Encrypted export requires a passphrase of at least 12 bytes in X-UDNS-Export-Passphrase.",
    );
  }
  return { encrypted: wantEnc, pqcFormat };
}

function formatPrivatePem(basePem: string, encrypted: boolean, pqcFormat: string | null): string {
  if (encrypted) {
    return syntheticPem(
      ["ENCRYPTED", "PRIVATE", "KEY"],
      `MIIBencrypted${pqcFormat ?? "seed"}${fakeHex(basePem, 32)}==`,
    );
  }
  if (pqcFormat && pqcFormat !== "seed") {
    return syntheticPem(
      ["PRIVATE", "KEY"],
      `MIIB${pqcFormat}${fakeHex(basePem + pqcFormat, 32)}==`,
    );
  }
  return basePem;
}

function canManageZoneCert(
  user: StoredUser,
  zone: StoredZone,
  cert?: StoredZoneCertificate,
): boolean {
  const ev = evalZone(user, zone);
  if (user.administrator || ev.capabilities.manage_certificates) return true;
  if (cert?.scope === "record" && isZoneDns01Active(zone) && ev.defaultViewRole === "editor") {
    return true;
  }
  return false;
}

function canDownloadZoneCert(
  user: StoredUser,
  zone: StoredZone,
  cert?: StoredZoneCertificate,
): boolean {
  const ev = evalZone(user, zone);
  if (
    user.administrator ||
    ev.capabilities.manage_certificates ||
    ev.capabilities.download_certificates
  ) {
    return true;
  }
  if (cert?.scope === "record" && isZoneDns01Active(zone) && ev.defaultViewRole === "editor") {
    return true;
  }
  return false;
}

function canManageZoneManagedKey(
  user: StoredUser,
  zone: StoredZone,
  key: StoredManagedKey,
): boolean {
  if (canManageZoneCert(user, zone)) return true;
  const ev = evalZone(user, zone);
  return (
    key.key_id !== "default" &&
    key.owner_record !== null &&
    key.owner_record.trim() !== "" &&
    isZoneDns01Active(zone) &&
    (ev.defaultViewRole === "editor" || ev.defaultViewRole === "zone_admin")
  );
}

function canDownloadZoneManagedKey(
  user: StoredUser,
  zone: StoredZone,
  key: StoredManagedKey,
): boolean {
  if (canDownloadZoneCert(user, zone)) return true;
  return canManageZoneManagedKey(user, zone, key);
}

function computeZoneCertsSummary(user: StoredUser) {
  let total = 0;
  let active = 0;
  let pending = 0;
  let error = 0;
  const zoneSet = new Set<string>();
  for (const c of state.zoneCerts.values()) {
    const z = state.zones.get(c.zone);
    if (!z || evalZone(user, z).role === undefined) continue;
    zoneSet.add(c.zone);
    total += 1;
    if (c.status === "active") active += 1;
    else if (
      c.status === "waiting_delegation" ||
      c.status === "issuing" ||
      c.status === "renewing"
    ) {
      pending += 1;
    } else if (c.status === "error" || c.status === "caa_blocked") {
      error += 1;
    }
  }
  return { total, active, pending, error, zones: zoneSet.size };
}

function computeManagedKeysSummary(user: StoredUser) {
  let total = 0;
  let global = 0;
  let zone = 0;
  let post_quantum = 0;
  for (const k of state.managedKeys.values()) {
    if (k.zone === null) {
      if (!user.administrator) continue;
      global += 1;
    } else {
      const z = state.zones.get(k.zone);
      if (!z || evalZone(user, z).role === undefined) continue;
      zone += 1;
    }
    total += 1;
    if (lookupAlgorithm(k.algorithm)?.post_quantum) post_quantum += 1;
  }
  return { total, global, zone, post_quantum };
}

function certReply(c: ZoneCertificate, status: 200 | 201 = 200): Answer {
  const etag = c.version ? `"${c.version}"` : (c.etag ?? '"v0"');
  return new Answer(status, c, { ETag: etag });
}

function zoneCertsCollectionRoute(
  ctx: Context,
  user: StoredUser,
  zone: StoredZone,
  rest: string[],
) {
  const [certId, sub, subArg] = rest;
  if (certId === undefined) {
    if (ctx.method === "GET") {
      const list = [...state.zoneCerts.values()]
        .filter((c) => c.zone === zone.name)
        .sort((a, b) =>
          a.cert_id === "default"
            ? -1
            : b.cert_id === "default"
              ? 1
              : a.cert_id.localeCompare(b.cert_id),
        )
        .map(viewZoneCert);
      return paginateExtended(list, ctx, { defaultLimit: 100, maxLimit: 1000, allowAll: true });
    }
    if (ctx.method === "POST") {
      const ev = evalZone(user, zone);
      const allowed =
        user.administrator ||
        Boolean(ev.capabilities.manage_certificates) ||
        (isZoneDns01Active(zone) && ev.defaultViewRole === "editor");
      if (!allowed) {
        throw new Failure("forbidden", "You do not have permission to create record certificates.");
      }
      if (zone.kind !== "primary" || isReverseZoneName(zone.name)) {
        throw new Failure(
          "zone_certificate_ineligible",
          "Automatic certificates are only supported for active forward primary zones.",
        );
      }
      const body = ctx.body as CreateRecordCertRequest;
      const recRaw = body.record_name.trim().toLowerCase().replace(/\.$/, "");
      if (recRaw === "") throw invalid("record_name", "Enter a record name inside this zone.");
      const fqdn =
        recRaw.endsWith(`.${zone.name}`) || recRaw === zone.name
          ? recRaw
          : `${recRaw}.${zone.name}`;
      const label = fqdn === zone.name ? "apex" : fqdn.slice(0, fqdn.length - zone.name.length - 1);
      const id = (body.cert_id ?? label)
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9_.-]/g, "-");
      if (!validCertIdRe.test(id) || id === "default") {
        throw invalid("cert_id", "Invalid record certificate ID.");
      }
      const sk = zoneCertStorageKey(zone.name, id);
      if (state.zoneCerts.has(sk)) {
        throw new Failure("name_in_use", "A certificate with this ID already exists in this zone.");
      }
      const now = isoAt(0);
      const mode = body.mode ?? "acme";
      const enabled = body.enabled ?? true;
      const profile = body.profile ?? "letsencrypt";
      const keyId = body.key_id ?? "default";
      const key = ensureDefaultManagedKey(zone.name, body.key_algorithm ?? "ecdsa-p384");
      const sans = [fqdn, ...(body.extra_sans ?? [])];
      const v1 = buildZoneCertVersion(`${zone.name}-${id}`, 1, {
        mode,
        profile,
        acme_profile: body.acme_profile ?? null,
        key_id: keyId,
        key_is_global: Boolean(body.key_is_global),
        key_version: key.current_version,
        key_algorithm: body.key_algorithm ?? key.algorithm,
        sans,
        issuer: mode === "manual" ? "CN=Manual Upload" : "CN=Simulated Let's Encrypt E6",
        not_before: now,
        not_after: isoAt(90 * day),
        issued_at: now,
      });
      const rec: StoredZoneCertificate = {
        zone: zone.name,
        cert_id: id,
        scope: "record",
        record_name: fqdn,
        mode,
        enabled,
        dns01_enabled: true,
        profile,
        acme_profile: body.acme_profile ?? null,
        include_apex: false,
        include_wildcard: false,
        extra_sans: [...(body.extra_sans ?? [])],
        key_id: keyId,
        key_is_global: Boolean(body.key_is_global),
        key_version: key.current_version,
        key_algorithm: body.key_algorithm ?? key.algorithm,
        rotate_on_renew: Boolean(body.rotate_on_renew),
        status: enabled ? "active" : "disabled",
        current_version: 1,
        sans,
        issuer: v1.issuer,
        serial: v1.serial,
        not_before: v1.not_before,
        not_after: v1.not_after,
        hashes: v1.hashes,
        etag: v1.etag,
        last_error: null,
        last_error_code: null,
        failure_count: 0,
        last_attempt_at: now,
        next_attempt_at: isoAt(60 * day),
        ari_window: null,
        created_at: now,
        updated_at: now,
        version: nextVersion(state),
        history: [v1],
      };
      state.zoneCerts.set(sk, rec);
      audit(user, "zone_cert.create", `${zone.name}/${id}`);
      return certReply(viewZoneCert(rec), 201);
    }
    throw new Failure("method_not_allowed", "Method not allowed.");
  }
  return zoneCertSingleRoute(ctx, user, zone, certId, [
    ...(sub !== undefined ? [sub] : []),
    ...(subArg !== undefined ? [subArg] : []),
  ]);
}

function zoneCertSingleRoute(
  ctx: Context,
  user: StoredUser,
  zone: StoredZone,
  certId: string,
  rest: string[],
) {
  const [sub, arg] = rest;
  const sk = zoneCertStorageKey(zone.name, certId);
  const existing = state.zoneCerts.get(sk);

  if (sub === undefined) {
    if (ctx.method === "GET") {
      if (existing) return certReply(viewZoneCert(existing));
      if (certId === "default") return certReply(defaultDisabledCert(zone.name));
      throw notFound();
    }
    if (ctx.method === "PUT") {
      return handleConfigureCert(ctx, user, zone, certId);
    }
    if (ctx.method === "DELETE") {
      if (!existing) throw notFound();
      if (!canManageZoneCert(user, zone, existing)) {
        throw new Failure("forbidden", "You do not have permission to delete this certificate.");
      }
      state.zoneCerts.delete(sk);
      audit(user, "zone_cert.delete", `${zone.name}/${certId}`);
      return nothing;
    }
    throw new Failure("method_not_allowed", "Method not allowed.");
  }

  if (sub === "config" && arg === undefined && ctx.method === "PUT") {
    return handleConfigureCert(ctx, user, zone, certId);
  }

  if (sub === "upload" && arg === undefined && ctx.method === "PUT") {
    if (!canManageZoneCert(user, zone, existing)) {
      throw new Failure("forbidden", "You do not have permission to upload certificates.");
    }
    const body = ctx.body as UploadZoneCertRequest;
    if (!body.cert_pem.includes("BEGIN CERTIFICATE")) {
      throw invalid("cert_pem", "Provide a valid PEM certificate chain.");
    }
    const now = isoAt(0);
    const key = ensureDefaultManagedKey(zone.name);
    const nextVer = (existing?.current_version ?? 0) + 1;
    const sans =
      existing?.sans ??
      (certId === "default" ? [zone.name, `*.${zone.name}`] : [`${certId}.${zone.name}`]);
    const ver = buildZoneCertVersion(`${zone.name}-${certId}`, nextVer, {
      mode: "manual",
      profile: existing?.profile ?? null,
      acme_profile: null,
      key_id: body.key_id ?? existing?.key_id ?? key.key_id,
      key_is_global: Boolean(body.key_is_global),
      key_version: key.current_version,
      key_algorithm: key.algorithm,
      sans,
      issuer: "CN=Manual Uploaded CA",
      not_before: now,
      not_after: isoAt(365 * day),
      issued_at: now,
    });
    if (existing) {
      if (existing.history[0]) existing.history[0].replaced_at = now;
      existing.mode = "manual";
      existing.enabled = true;
      existing.status = "active";
      existing.current_version = nextVer;
      existing.key_id = ver.key_id;
      if (body.key_is_global !== undefined) existing.key_is_global = body.key_is_global;
      existing.key_version = ver.key_version;
      existing.key_algorithm = ver.key_algorithm;
      existing.issuer = ver.issuer;
      existing.serial = ver.serial;
      existing.not_before = ver.not_before;
      existing.not_after = ver.not_after;
      existing.hashes = ver.hashes;
      existing.etag = ver.etag;
      existing.last_error = null;
      existing.last_error_code = null;
      existing.updated_at = now;
      existing.version = nextVersion(state);
      existing.history = [ver, ...existing.history];
      audit(user, "zone_cert.upload", `${zone.name}/${certId}`);
      return certReply(viewZoneCert(existing));
    }
    const createdRec: StoredZoneCertificate = {
      zone: zone.name,
      cert_id: certId,
      scope: certId === "default" ? "zone" : "record",
      record_name: certId === "default" ? null : (body.record_name ?? `${certId}.${zone.name}`),
      mode: "manual",
      enabled: true,
      dns01_enabled: false,
      profile: null,
      acme_profile: null,
      include_apex: certId === "default",
      include_wildcard: certId === "default",
      extra_sans: [],
      key_id: ver.key_id,
      key_is_global: Boolean(body.key_is_global),
      key_version: ver.key_version,
      key_algorithm: ver.key_algorithm,
      rotate_on_renew: false,
      status: "active",
      current_version: 1,
      sans,
      issuer: ver.issuer,
      serial: ver.serial,
      not_before: ver.not_before,
      not_after: ver.not_after,
      hashes: ver.hashes,
      etag: ver.etag,
      last_error: null,
      last_error_code: null,
      failure_count: 0,
      last_attempt_at: now,
      next_attempt_at: null,
      ari_window: null,
      created_at: now,
      updated_at: now,
      version: nextVersion(state),
      history: [ver],
    };
    state.zoneCerts.set(sk, createdRec);
    audit(user, "zone_cert.upload", `${zone.name}/${certId}`);
    return certReply(viewZoneCert(createdRec));
  }

  if (sub === "renew" && arg === undefined && ctx.method === "POST") {
    if (!existing) throw notFound();
    if (!canManageZoneCert(user, zone, existing)) {
      throw new Failure("forbidden", "You do not have permission to renew this certificate.");
    }
    const now = isoAt(0);
    const nextVer = existing.current_version + 1;
    const key = ensureDefaultManagedKey(zone.name, existing.key_algorithm ?? "ecdsa-p384");
    const ver = buildZoneCertVersion(`${zone.name}-${certId}`, nextVer, {
      mode: "acme",
      profile: existing.profile ?? "letsencrypt",
      acme_profile: existing.acme_profile,
      key_id: existing.key_id ?? key.key_id,
      key_is_global: existing.key_is_global,
      key_version: existing.rotate_on_renew ? key.current_version + 1 : key.current_version,
      key_algorithm: existing.key_algorithm ?? key.algorithm,
      sans: existing.sans,
      issuer: "CN=Simulated Let's Encrypt E6",
      not_before: now,
      not_after: isoAt(90 * day),
      issued_at: now,
    });
    if (existing.history[0]) existing.history[0].replaced_at = now;
    existing.status = "active";
    existing.current_version = nextVer;
    existing.issuer = ver.issuer;
    existing.serial = ver.serial;
    existing.not_before = ver.not_before;
    existing.not_after = ver.not_after;
    existing.hashes = ver.hashes;
    existing.etag = ver.etag;
    existing.last_error = null;
    existing.last_error_code = null;
    existing.failure_count = 0;
    existing.last_attempt_at = now;
    existing.next_attempt_at = isoAt(60 * day);
    existing.updated_at = now;
    existing.version = nextVersion(state);
    existing.history = [ver, ...existing.history];
    audit(user, "zone_cert.renew", `${zone.name}/${certId}`);
    return viewZoneCert(existing);
  }

  if (sub === "revoke" && arg === undefined && ctx.method === "POST") {
    if (!existing) throw notFound();
    if (!canManageZoneCert(user, zone, existing)) {
      throw new Failure("forbidden", "You do not have permission to revoke this certificate.");
    }
    const body = (ctx.body ?? {}) as RevokeZoneCertRequest;
    const now = isoAt(0);
    const reason = body.reason ?? "unspecified";
    if (existing.history[0]) {
      existing.history[0].revoked_at = now;
      existing.history[0].revocation_reason = reason;
    }
    if (body.reissue) {
      const nextVer = existing.current_version + 1;
      const ver = buildZoneCertVersion(`${zone.name}-${certId}-reissue`, nextVer, {
        mode: "acme",
        profile: existing.profile ?? "letsencrypt",
        acme_profile: existing.acme_profile,
        key_id: existing.key_id ?? "default",
        key_is_global: existing.key_is_global,
        key_version: existing.key_version + 1,
        key_algorithm: existing.key_algorithm ?? "ecdsa-p384",
        sans: existing.sans,
        issuer: "CN=Simulated Let's Encrypt E6",
        not_before: now,
        not_after: isoAt(90 * day),
        issued_at: now,
      });
      existing.current_version = nextVer;
      existing.key_version = ver.key_version;
      existing.status = "active";
      existing.issuer = ver.issuer;
      existing.serial = ver.serial;
      existing.not_before = ver.not_before;
      existing.not_after = ver.not_after;
      existing.hashes = ver.hashes;
      existing.etag = ver.etag;
      existing.history = [ver, ...existing.history];
    } else {
      existing.status = "disabled";
      existing.enabled = false;
    }
    existing.updated_at = now;
    existing.version = nextVersion(state);
    audit(user, "zone_cert.revoke", `${zone.name}/${certId}`, `reason=${reason}`);
    return viewZoneCert(existing);
  }

  if (sub === "bundle" && arg === undefined && ctx.method === "GET") {
    if (!existing || existing.history.length === 0) throw notFound();
    if (!canDownloadZoneCert(user, zone, existing)) {
      throw new Failure("forbidden", "You do not have permission to download this private key.");
    }
    const { encrypted, pqcFormat } = checkPrivateDownloadExport(ctx);
    const cur = existing.history[0];
    if (!cur) throw notFound();
    const bundle: ZoneCertificateBundle = {
      zone: existing.zone,
      cert_id: existing.cert_id,
      cert_version: cur.version,
      mode: cur.mode,
      key_id: cur.key_id,
      key_version: cur.key_version,
      key_algorithm: cur.key_algorithm,
      sans: [...cur.sans],
      issuer: cur.issuer,
      serial: cur.serial,
      not_before: cur.not_before,
      not_after: cur.not_after,
      private_key: formatPrivatePem(cur.private_key, encrypted, pqcFormat),
      public_key: cur.public_key,
      certificate: cur.certificate,
      intermediate: cur.intermediate,
      fullchain: cur.fullchain,
      hashes: { ...cur.hashes },
      sha256sums: cur.sha256sums,
      etag: cur.etag,
    };
    return new Answer(200, bundle, { ETag: cur.etag, ...noStoreHeaders });
  }

  if (sub === "files" && arg !== undefined && ctx.method === "GET") {
    const cur = existing?.history[0];
    if (!existing || !cur) throw notFound();
    if (arg === "privkey.pem") {
      if (!canDownloadZoneCert(user, zone, existing)) {
        throw new Failure("forbidden", "You do not have permission to download this private key.");
      }
      const { encrypted, pqcFormat } = checkPrivateDownloadExport(ctx);
      return new Answer(200, formatPrivatePem(cur.private_key, encrypted, pqcFormat), {
        "Content-Type": "application/x-pem-file",
        ETag: cur.etag,
        ...noStoreHeaders,
      });
    }
    const map: Record<string, { body: string; ct: string }> = {
      "pubkey.pem": { body: cur.public_key, ct: "application/x-pem-file" },
      "cert.pem": { body: cur.certificate, ct: "application/x-pem-file" },
      "chain.pem": { body: cur.intermediate, ct: "application/x-pem-file" },
      "fullchain.pem": { body: cur.fullchain, ct: "application/x-pem-file" },
      SHA256SUMS: { body: cur.sha256sums, ct: "text/plain; charset=utf-8" },
    };
    const found = map[arg];
    if (!found) throw notFound();
    return new Answer(200, found.body, { "Content-Type": found.ct, ETag: cur.etag });
  }

  if (sub === "history" && ctx.method === "GET") {
    if (arg === undefined) {
      const items = (existing?.history ?? []).map((v) =>
        viewCertVersionSummary(zone.name, certId, v),
      );
      return paginateExtended(items, ctx, { defaultLimit: 50, maxLimit: 1000, allowAll: true });
    }
    const verNum = Number(arg);
    const ver = existing?.history.find((v) => v.version === verNum);
    if (!existing || !ver) throw notFound();
    const includePrivate = ctx.query.get("include_private") === "true";
    let priv: string | null = null;
    if (includePrivate) {
      if (!canDownloadZoneCert(user, zone, existing)) {
        throw new Failure("forbidden", "You do not have permission to download this private key.");
      }
      const { encrypted, pqcFormat } = checkPrivateDownloadExport(ctx);
      priv = formatPrivatePem(ver.private_key, encrypted, pqcFormat);
    }
    const detail: ZoneCertificateVersionDetail = {
      ...viewCertVersionSummary(zone.name, certId, ver),
      private_key: priv,
      public_key: ver.public_key,
      certificate: ver.certificate,
      intermediate: ver.intermediate,
      fullchain: ver.fullchain,
      sha256sums: ver.sha256sums,
    };
    return new Answer(200, detail, includePrivate ? noStoreHeaders : {});
  }

  throw new Failure("route_not_found", "The API has no such path.");
}

function handleConfigureCert(
  ctx: Context,
  user: StoredUser,
  zone: StoredZone,
  certId: string,
): Answer {
  const sk = zoneCertStorageKey(zone.name, certId);
  const existing = state.zoneCerts.get(sk);
  if (!canManageZoneCert(user, zone, existing)) {
    throw new Failure("forbidden", "You do not have permission to configure certificates.");
  }
  if (zone.kind !== "primary" || isReverseZoneName(zone.name)) {
    throw new Failure(
      "zone_certificate_ineligible",
      "Automatic certificates are only supported for active forward primary zones.",
    );
  }
  const body = ctx.body as ConfigureZoneCertRequest;
  const now = isoAt(0);
  const includeApex = body.include_apex ?? existing?.include_apex ?? true;
  const includeWildcard = body.include_wildcard ?? existing?.include_wildcard ?? true;
  const extraSans = body.extra_sans ?? existing?.extra_sans ?? [];
  const sans =
    certId === "default"
      ? [
          ...(includeApex ? [zone.name] : []),
          ...(includeWildcard ? [`*.${zone.name}`] : []),
          ...extraSans,
        ]
      : [existing?.record_name ?? `${certId}.${zone.name}`, ...extraSans];
  const profile = body.profile ?? existing?.profile ?? "letsencrypt";
  const keyAlg = body.key_algorithm ?? existing?.key_algorithm ?? "ecdsa-p384";
  const key = ensureDefaultManagedKey(zone.name, keyAlg === "auto" ? "ecdsa-p384" : keyAlg);
  if (existing) {
    existing.enabled = body.enabled;
    if (body.dns01_enabled !== undefined) existing.dns01_enabled = body.dns01_enabled;
    else if (body.enabled) existing.dns01_enabled = true;
    existing.profile = profile;
    if (body.acme_profile !== undefined) existing.acme_profile = body.acme_profile;
    existing.include_apex = includeApex;
    existing.include_wildcard = includeWildcard;
    existing.extra_sans = [...extraSans];
    existing.sans = sans;
    if (body.key_id !== undefined) existing.key_id = body.key_id;
    if (body.key_is_global !== undefined) existing.key_is_global = body.key_is_global;
    if (body.key_algorithm !== undefined) existing.key_algorithm = body.key_algorithm;
    if (body.rotate_on_renew !== undefined) existing.rotate_on_renew = body.rotate_on_renew;
    existing.status = body.enabled
      ? existing.current_version > 0
        ? "active"
        : "waiting_delegation"
      : "disabled";
    existing.updated_at = now;
    existing.version = nextVersion(state);
    audit(user, "zone_cert.configure", `${zone.name}/${certId}`);
    return certReply(viewZoneCert(existing));
  }
  const createdRec: StoredZoneCertificate = {
    zone: zone.name,
    cert_id: certId,
    scope: certId === "default" ? "zone" : "record",
    record_name: certId === "default" ? null : `${certId}.${zone.name}`,
    mode: "acme",
    enabled: body.enabled,
    dns01_enabled: body.dns01_enabled ?? body.enabled,
    profile,
    acme_profile: body.acme_profile ?? null,
    include_apex: includeApex,
    include_wildcard: includeWildcard,
    extra_sans: [...extraSans],
    key_id: body.key_id ?? key.key_id,
    key_is_global: Boolean(body.key_is_global),
    key_version: key.current_version,
    key_algorithm: keyAlg,
    rotate_on_renew: Boolean(body.rotate_on_renew),
    status: body.enabled ? "waiting_delegation" : "disabled",
    current_version: 0,
    sans,
    issuer: null,
    serial: null,
    not_before: null,
    not_after: null,
    hashes: null,
    etag: null,
    last_error: null,
    last_error_code: null,
    failure_count: 0,
    last_attempt_at: null,
    next_attempt_at: body.enabled ? isoAt(30_000) : null,
    ari_window: null,
    created_at: now,
    updated_at: now,
    version: nextVersion(state),
    history: [],
  };
  state.zoneCerts.set(sk, createdRec);
  audit(user, "zone_cert.configure", `${zone.name}/${certId}`);
  return certReply(viewZoneCert(createdRec));
}

function viewManagedKey(k: StoredManagedKey): ManagedKey {
  const cur = k.versions.find((v) => v.version === k.current_version) ?? k.versions.at(-1);
  return {
    zone: k.zone,
    key_id: k.key_id,
    global: k.zone === null,
    algorithm: k.algorithm,
    key_bits: k.key_bits,
    usage: k.usage,
    description: k.description,
    current_version: k.current_version,
    rotate_on_renew: k.rotate_on_renew,
    bindings: [...k.bindings],
    owner_record: k.owner_record,
    public_key_pem: cur?.public_key_pem ?? null,
    public_key_sha256: cur?.public_key_sha256 ?? null,
    created_at: k.created_at,
    updated_at: k.updated_at,
    last_rotated_at: k.last_rotated_at,
    last_rotation_reason: k.last_rotation_reason,
    version: k.version,
  };
}

function viewManagedKeyVer(keyId: string, v: StoredManagedKeyVersion): ManagedKeyVersion {
  return {
    key_id: keyId,
    version: v.version,
    algorithm: v.algorithm,
    key_bits: v.key_bits,
    status: v.status,
    public_key_pem: v.public_key_pem,
    public_key_sha256: v.public_key_sha256,
    private_key_sha256: v.private_key_sha256,
    imported: v.imported,
    private_missing: v.private_missing,
    rotation_reason: v.rotation_reason,
    created_at: v.created_at,
    activated_at: v.activated_at,
    replaced_at: v.replaced_at,
    compromised_at: v.compromised_at,
  };
}

function viewManagedKeyDetail(k: StoredManagedKey): ManagedKeyDetail {
  return {
    ...viewManagedKey(k),
    versions: k.versions.map((v) => viewManagedKeyVer(k.key_id, v)),
  };
}

function managedKeysRoute(ctx: Context, user: StoredUser, zone: StoredZone | null, rest: string[]) {
  const [keyId, sub, verStr, verAction] = rest;

  if (keyId === undefined) {
    if (ctx.method === "GET") {
      const zoneFilter = (ctx.query.get("zone") ?? "").trim().toLowerCase();
      const scopeFilter = (ctx.query.get("scope") ?? "all").trim().toLowerCase();
      const items = [...state.managedKeys.values()]
        .filter((k) => {
          if (zone !== null) return k.zone === zone.name;
          if (scopeFilter === "global" && k.zone !== null) return false;
          if (scopeFilter === "zone" && k.zone === null) return false;
          if (zoneFilter !== "" && (k.zone ?? "").toLowerCase() !== zoneFilter) return false;
          if (k.zone === null) return user.administrator;
          const z = state.zones.get(k.zone);
          return z !== undefined && evalZone(user, z).role !== undefined;
        })
        .sort(
          (a, b) => (a.zone ?? "").localeCompare(b.zone ?? "") || a.key_id.localeCompare(b.key_id),
        )
        .map(viewManagedKey);
      return paginateExtended(items, ctx, { defaultLimit: 100, maxLimit: 1000, allowAll: true });
    }
    if (ctx.method === "POST") {
      if (zone === null) {
        requireAdministrator(user);
      } else if (!canManageZoneCert(user, zone)) {
        throw new Failure("forbidden", "You do not have permission to create managed keys.");
      }
      const body = ctx.body as CreateManagedKeyRequest;
      const cleanId = body.key_id.trim().toLowerCase();
      if (!validSlugRe.test(cleanId)) {
        throw invalid("key_id", "Use lowercase letters, digits, hyphens, or underscores.");
      }
      const sk = managedKeyStorageKey(zone?.name ?? null, cleanId);
      if (state.managedKeys.has(sk)) {
        throw new Failure("name_in_use", "A managed key with this ID already exists.");
      }
      const algName = (body.algorithm ?? "ecdsa-p384").trim().toLowerCase();
      const alg = lookupAlgorithm(algName);
      if (!alg) throw invalid("algorithm", `Unsupported algorithm: ${algName}.`);
      if (
        alg.algorithm === "rsa-16384" &&
        !body.private_key_pem &&
        !state.policy.allow_rsa_16384_generate
      ) {
        throw invalid(
          "algorithm",
          "RSA-16384 generation is disabled by server policy (upload is still allowed).",
        );
      }
      const now = isoAt(0);
      const imported = Boolean(body.private_key_pem && body.private_key_pem.trim() !== "");
      const v1: StoredManagedKeyVersion = {
        version: 1,
        algorithm: alg.algorithm,
        key_bits: alg.key_bits,
        status: "active",
        public_key_pem: syntheticPem(["PUBLIC", "KEY"], `MFkw${fakeHex(`${sk}:v1:pub`, 32)}==`),
        private_key_pem:
          imported && body.private_key_pem != null
            ? body.private_key_pem.trim()
            : syntheticPem(["PRIVATE", "KEY"], `MIIB${fakeHex(`${sk}:v1:priv`, 32)}==`),
        public_key_sha256: fakeHex(`${sk}:v1:pub`, 64),
        private_key_sha256: fakeHex(`${sk}:v1:priv`, 64),
        imported,
        private_missing: false,
        rotation_reason: null,
        created_at: now,
        activated_at: now,
        replaced_at: null,
        compromised_at: null,
      };
      const rec: StoredManagedKey = {
        zone: zone?.name ?? null,
        key_id: cleanId,
        algorithm: alg.algorithm,
        key_bits: alg.key_bits,
        usage:
          body.usage != null && body.usage.trim() !== ""
            ? body.usage.trim()
            : alg.can_sign
              ? "tls"
              : "kem",
        description: body.description?.trim() ?? "",
        current_version: 1,
        rotate_on_renew: Boolean(body.rotate_on_renew),
        bindings: [],
        owner_record: body.owner_record ?? null,
        created_at: now,
        updated_at: now,
        last_rotated_at: null,
        last_rotation_reason: null,
        version: nextVersion(state),
        versions: [v1],
      };
      state.managedKeys.set(sk, rec);
      audit(user, "managed_key.create", sk, alg.algorithm);
      const detail = viewManagedKeyDetail(rec);
      return new Answer(201, detail, { ETag: `"${rec.version}"` });
    }
    throw new Failure("method_not_allowed", "Method not allowed.");
  }

  const sk = managedKeyStorageKey(zone?.name ?? null, keyId);
  const key = state.managedKeys.get(sk);
  if (!key) throw notFound();
  if (zone === null && !user.administrator) throw notFound();

  if (sub === undefined) {
    if (ctx.method === "GET") {
      return new Answer(200, viewManagedKeyDetail(key), { ETag: `"${key.version}"` });
    }
    if (ctx.method === "PUT") {
      if (zone === null) requireAdministrator(user);
      else if (!canManageZoneManagedKey(user, zone, key)) {
        throw new Failure("forbidden", "You do not have permission to update this key.");
      }
      const body = ctx.body as UpdateManagedKeyRequest;
      if (body.rotate_on_renew !== undefined) key.rotate_on_renew = body.rotate_on_renew;
      if (body.description !== undefined && body.description !== null) {
        key.description = body.description.trim();
      }
      if (body.algorithm !== undefined && body.algorithm !== null && body.algorithm.trim() !== "") {
        const alg = lookupAlgorithm(body.algorithm);
        if (!alg) throw invalid("algorithm", "Unsupported algorithm.");
        key.algorithm = alg.algorithm;
        key.key_bits = alg.key_bits;
      }
      key.updated_at = isoAt(0);
      key.version = nextVersion(state);
      audit(user, "managed_key.update", sk);
      return new Answer(200, viewManagedKey(key), { ETag: `"${key.version}"` });
    }
    if (ctx.method === "DELETE") {
      if (zone === null) requireAdministrator(user);
      else if (!canManageZoneManagedKey(user, zone, key)) {
        throw new Failure("forbidden", "You do not have permission to delete this key.");
      }
      if (key.bindings.length > 0) {
        throw new Failure(
          "key_in_use",
          "This managed key is currently bound to an active certificate and cannot be deleted.",
        );
      }
      state.managedKeys.delete(sk);
      audit(user, "managed_key.delete", sk);
      return nothing;
    }
    throw new Failure("method_not_allowed", "Method not allowed.");
  }

  if (sub === "rotate" && ctx.method === "POST") {
    if (zone === null) requireAdministrator(user);
    else if (!canManageZoneManagedKey(user, zone, key)) {
      throw new Failure("forbidden", "You do not have permission to rotate this key.");
    }
    const body = (ctx.body ?? {}) as RotateManagedKeyRequest;
    const algName =
      body.algorithm != null && body.algorithm.trim() !== ""
        ? body.algorithm.trim()
        : key.algorithm;
    const alg = lookupAlgorithm(algName);
    if (!alg) throw invalid("algorithm", "Unsupported algorithm.");
    const now = isoAt(0);
    for (const prev of key.versions) {
      if (prev.status === "active") {
        prev.status = body.mark_previous_compromised ? "compromised" : "retired";
        prev.replaced_at = now;
        if (body.mark_previous_compromised) prev.compromised_at = now;
      }
    }
    const nextNum = key.current_version + 1;
    const imported = Boolean(body.private_key_pem && body.private_key_pem.trim() !== "");
    const nextVer: StoredManagedKeyVersion = {
      version: nextNum,
      algorithm: alg.algorithm,
      key_bits: alg.key_bits,
      status: "active",
      public_key_pem: syntheticPem(
        ["PUBLIC", "KEY"],
        `MFkw${fakeHex(`${sk}:v${String(nextNum)}:pub`, 32)}==`,
      ),
      private_key_pem:
        imported && body.private_key_pem != null
          ? body.private_key_pem.trim()
          : syntheticPem(
              ["PRIVATE", "KEY"],
              `MIIB${fakeHex(`${sk}:v${String(nextNum)}:priv`, 32)}==`,
            ),
      public_key_sha256: fakeHex(`${sk}:v${String(nextNum)}:pub`, 64),
      private_key_sha256: fakeHex(`${sk}:v${String(nextNum)}:priv`, 64),
      imported,
      private_missing: false,
      rotation_reason:
        body.reason != null && body.reason.trim() !== "" ? body.reason.trim() : "manual",
      created_at: now,
      activated_at: now,
      replaced_at: null,
      compromised_at: null,
    };
    key.algorithm = alg.algorithm;
    key.key_bits = alg.key_bits;
    key.current_version = nextNum;
    key.last_rotated_at = now;
    key.last_rotation_reason = nextVer.rotation_reason;
    key.updated_at = now;
    key.version = nextVersion(state);
    key.versions = [...key.versions, nextVer];
    audit(user, "managed_key.rotate", sk, `v${String(nextNum)}`);
    return viewManagedKeyDetail(key);
  }

  if (sub === "csr" && ctx.method === "POST") {
    if (zone === null) requireAdministrator(user);
    else if (!canManageZoneManagedKey(user, zone, key)) {
      throw new Failure("forbidden", "You do not have permission to generate a CSR for this key.");
    }
    const alg = lookupAlgorithm(key.algorithm);
    if (alg && !alg.can_sign) {
      throw invalid("algorithm", `Algorithm ${key.algorithm} cannot sign PKCS#10 CSRs.`);
    }
    const body = (ctx.body ?? {}) as ManagedKeyCsrRequest;
    const verNum = body.version ?? key.current_version;
    const ver = key.versions.find((v) => v.version === verNum);
    if (!ver) throw notFound();
    const resp: ManagedKeyCsrResponse = {
      zone: key.zone,
      key_id: key.key_id,
      version: ver.version,
      algorithm: ver.algorithm,
      csr_pem: syntheticPem(
        ["CERTIFICATE", "REQUEST"],
        `MIIBcsr${fakeHex(`${sk}:v${String(ver.version)}:${body.common_name ?? ""}`, 40)}==`,
      ),
    };
    return resp;
  }

  if (sub === "versions") {
    if (verStr === undefined && ctx.method === "GET") {
      const items = key.versions.map((v) => viewManagedKeyVer(key.key_id, v));
      return paginateExtended(items, ctx, { defaultLimit: 50, maxLimit: 1000, allowAll: true });
    }
    const verNum = verStr === "latest" ? key.current_version : Number(verStr);
    const ver = key.versions.find((v) => v.version === verNum);
    if (!ver) throw notFound();
    const canDownload =
      zone === null ? user.administrator : canDownloadZoneManagedKey(user, zone, key);
    if (!canDownload) {
      throw new Failure("forbidden", "You do not have permission to download this private key.");
    }
    if (verAction === "private" && ctx.method === "GET") {
      const { encrypted, pqcFormat } = checkPrivateDownloadExport(ctx);
      const resp: ManagedKeyPrivateResponse = {
        zone: key.zone,
        key_id: key.key_id,
        version: ver.version,
        algorithm: ver.algorithm,
        format: encrypted ? "pkcs8_encrypted_pem" : "pkcs8_pem",
        pqc_format: pqcFormat,
        private_key_pem: formatPrivatePem(ver.private_key_pem, encrypted, pqcFormat),
        public_key_pem: ver.public_key_pem,
        public_key_sha256: ver.public_key_sha256,
        private_key_sha256: ver.private_key_sha256,
      };
      return new Answer(200, resp, noStoreHeaders);
    }
    if (verAction === "export" && ctx.method === "POST") {
      requireDownloadReauth();
      const body = (ctx.body ?? {}) as ManagedKeyExportRequest;
      const requireEnc = state.policy.require_encrypted_export;
      const format = body.format ?? (requireEnc ? "pkcs8_encrypted_pem" : "pkcs8_pem");
      const pass = body.passphrase ?? "";
      if (requireEnc && format !== "pkcs8_encrypted_pem") {
        throw invalid("format", "Server policy requires encrypted PKCS#8 PEM export.");
      }
      if (format === "pkcs8_encrypted_pem" && pass.length < 12) {
        throw invalid("passphrase", "Enter a passphrase of at least 12 characters.");
      }
      const pqcFormat = body.pqc_format ?? null;
      const resp: ManagedKeyPrivateResponse = {
        zone: key.zone,
        key_id: key.key_id,
        version: ver.version,
        algorithm: ver.algorithm,
        format,
        pqc_format: pqcFormat,
        private_key_pem: formatPrivatePem(
          ver.private_key_pem,
          format === "pkcs8_encrypted_pem",
          pqcFormat,
        ),
        public_key_pem: ver.public_key_pem,
        public_key_sha256: ver.public_key_sha256,
        private_key_sha256: ver.private_key_sha256,
      };
      return new Answer(200, resp, noStoreHeaders);
    }
  }

  throw new Failure("route_not_found", "The API has no such path.");
}

function globalZoneCertsRoute(ctx: Context, user: StoredUser, rest: string[]) {
  const [sub, profileName, action] = rest;
  if (sub === undefined && ctx.method === "GET") {
    const zoneFilter = (ctx.query.get("zone") ?? "").trim().toLowerCase();
    const statusFilter = (ctx.query.get("status") ?? "").trim().toLowerCase();
    const items = [...state.zoneCerts.values()]
      .filter((c) => {
        const z = state.zones.get(c.zone);
        if (!z || evalZone(user, z).role === undefined) return false;
        if (zoneFilter !== "" && !c.zone.toLowerCase().includes(zoneFilter)) return false;
        if (statusFilter !== "" && c.status !== statusFilter) return false;
        return true;
      })
      .sort((a, b) => a.zone.localeCompare(b.zone) || a.cert_id.localeCompare(b.cert_id))
      .map(viewZoneCert);
    const paged = paginateExtended(items, ctx, {
      defaultLimit: 100,
      maxLimit: 1000,
      allowAll: true,
    });
    const accounts = state.zoneCertProfiles
      .map((p) => p.account)
      .filter((a): a is NonNullable<typeof a> => a !== null);
    const resp: ZoneCertInventoryPage = {
      ...paged,
      accounts,
    };
    return resp;
  }
  if (sub === "profiles" && profileName === undefined && ctx.method === "GET") {
    const resp: ZoneCertProfilesResponse = {
      enabled: state.policy.zone_certificates_enabled,
      default_enabled: state.policy.zone_certificates_default_enabled,
      default_profile: state.zoneCertProfiles[0]?.name ?? "letsencrypt",
      profiles: state.zoneCertProfiles.map((p) => ({
        ...p,
        caa_identities: [...p.caa_identities],
        account: p.account ? { ...p.account } : null,
      })),
      algorithms: ASYMMETRIC_ALGORITHMS.map((a) => ({ ...a })),
      policy: { ...state.policy },
    };
    return resp;
  }
  if (
    sub === "accounts" &&
    profileName !== undefined &&
    action === "roll-key" &&
    ctx.method === "POST"
  ) {
    requireAdministrator(user);
    const prof = state.zoneCertProfiles.find((p) => p.name === profileName);
    if (!prof?.account) throw notFound();
    const body = (ctx.body ?? {}) as RollZoneAcmeAccountKeyRequest;
    const now = isoAt(0);
    const nextAlg =
      body.algorithm != null && body.algorithm.trim() !== ""
        ? body.algorithm.trim()
        : prof.account.algorithm;
    const nextVer = prof.account.key_version + 1;
    const nextThumb = fakeHex(`roll:${prof.name}:v${String(nextVer)}:${nextAlg}`, 43);
    prof.account = {
      ...prof.account,
      algorithm: nextAlg,
      key_version: nextVer,
      thumbprint: nextThumb,
      key_rolled_at: now,
      updated_at: now,
    };
    audit(user, "zone_cert_account.roll_key", prof.name, `v${String(nextVer)}`);
    const resp: RollZoneAcmeAccountKeyResponse = {
      profile: prof.name,
      thumbprint: nextThumb,
      account: { ...prof.account },
    };
    return resp;
  }
  throw new Failure("route_not_found", "The API has no such path.");
}

function route(ctx: Context): unknown {
  const [first, second, ...rest] = ctx.path;
  if (ctx.method !== "GET" && !ctx.fromInterface) {
    throw new Failure("forged_request", "This request did not come from the interface.");
  }
  if (first === "session" && second === undefined) return session(ctx);
  const user = currentUser();
  checkAccount(ctx, user);
  if (first === "session" && second === "reauthenticate" && rest.length === 0) {
    return reauthenticateSession(ctx, user);
  }
  if (first === "me") return me(ctx, user);
  if (user.must_change_password) {
    throw new Failure("password_change_required", "Change your password first.");
  }
  if (first === "status") return status(user);
  const { responses } = scenario.get();
  if (responses === "failing") {
    throw new Failure("storage_unavailable", "The server could not read its database.");
  }
  switch (first) {
    case "zones":
      return second === undefined ? zones(ctx, user) : zoneRoutes(ctx, user, second, rest);
    case "keys":
      return keysRoutes(ctx, user, second, rest);
    case "record-groups":
      return recordGroupRoutes(ctx, user, second, rest);
    case "tokens":
      return tokens(ctx, user, second);
    case "users":
      return users(ctx, user, ctx.path.slice(1));
    case "tenants":
      return tenants(ctx, user, ctx.path.slice(1));
    case "servers":
      return servers(ctx, user, second);
    case "debug":
      return serverSwitch(ctx, user, "debug");
    case "query-log":
      if (second === "entries" && rest.length === 0 && ctx.method === "GET") {
        return queryLogEntries(ctx, user);
      }
      if (second === "export" && rest.length === 0 && ctx.method === "GET") {
        return queryLogExport(ctx, user);
      }
      if (second === undefined) return serverSwitch(ctx, user, "queryLog");
      throw new Failure("route_not_found", "The API has no such path.");
    case "audit":
      return logPage(ctx, user, state.audit);
    case "access-log":
      return logPage(ctx, user, state.access);
    case "tree":
      return treeRoutes(ctx, user, second, rest);
    case "search":
      if (second === "records" && rest.length === 0 && ctx.method === "GET") {
        return searchRecordsRoute(ctx, user);
      }
      throw new Failure("route_not_found", "The API has no such path.");
    default:
      throw new Failure("route_not_found", "The API has no such path.");
  }
}

function answer(path: string, init: RequestInit): Response {
  const url = new URL(path, "http://simulated.invalid");
  const body = typeof init.body === "string" ? (JSON.parse(init.body) as unknown) : undefined;
  const headers = new Headers(init.headers);
  const ctx: Context = {
    method: init.method ?? "GET",
    path: url.pathname.split("/").slice(3).map(decodeURIComponent),
    query: url.searchParams,
    body,
    ifMatch: headers.get("If-Match"),
    ifNone: headers.get("If-None-Match") === "*",
    fromInterface: headers.has("X-UDNS-Request"),
    expectedAccount: headers.get("X-UDNS-Account"),
    exportPassphrase: headers.get("X-UDNS-Export-Passphrase"),
  };
  try {
    const result = route(ctx);
    const {
      status: code,
      body: content,
      headers: more,
    } = result instanceof Answer ? result : new Answer(200, result);
    if (content === undefined) return new Response(null, { status: code, headers: more });
    if (
      typeof content === "string" &&
      (more["Content-Type"]?.startsWith("text/") ||
        more["Content-Type"]?.startsWith("application/x-pem-file") ||
        more["Content-Type"]?.startsWith("application/x-ndjson"))
    ) {
      return new Response(content, { status: code, headers: more });
    }
    return Response.json(content, { status: code, headers: more });
  } catch (error) {
    if (!(error instanceof Failure)) throw error;
    const { problem } = error;
    return new Response(JSON.stringify(problem), {
      status: problem.status,
      headers: {
        "Content-Type": "application/problem+json",
        ...(problem.status === 401 ? { "WWW-Authenticate": "Bearer" } : {}),
        ...([429, 503].includes(problem.status) ? { "Retry-After": String(error.wait) } : {}),
      },
    });
  }
}

/** Neither a reading, nor a session, nor an export, nor the plan of a restoration. */
function isChange(path: string, { method = "GET" }: RequestInit): boolean {
  const url = new URL(path, "http://simulated.invalid");
  return (
    method !== "GET" &&
    !url.pathname.endsWith("/session") &&
    !url.pathname.endsWith("/session/reauthenticate") &&
    !url.pathname.endsWith("/export") &&
    !url.pathname.endsWith("/generate-secret") &&
    !url.pathname.endsWith("/generate/preview") &&
    url.searchParams.get("dry_run") !== "true"
  );
}

export const simulatedTransport: Transport = async (path, init) => {
  const delay = scenario.get().responses === "slow" ? 4000 : latency;
  if (delay > 0) {
    await new Promise((resolve) => setTimeout(resolve, delay));
  }
  init.signal?.throwIfAborted();
  const response = answer(path, init);
  if (response.ok && scenario.get().loseNext && isChange(path, init)) {
    scenario.set({ loseNext: false });
    // What `fetch` says when the connection falls.
    throw new TypeError("Failed to fetch");
  }
  return response;
};
