import type { Untrusted } from "../untrusted";
import type {
  AccessEntry,
  Account,
  AcmeAccountRollResponse,
  AcmeAccountStatus,
  AsymmetricAlgorithmInfo,
  AuditEntry,
  AutoPTRConfig,
  BackupKeyStatus,
  Batch,
  CapabilityName,
  CatalogGroupProfile,
  CatalogMember,
  CatalogMembers,
  CreatedToken,
  CreatedTsigKey,
  CreatedZones,
  DefaultViewRole,
  Denial,
  Dnssec,
  DnssecAction,
  DnssecDsState,
  DnssecExportFormat,
  DnssecKey,
  DnssecKeyExportResponse,
  DnssecKeyInventoryItem,
  DnssecKeysSummary,
  DnssecPrivateStatus,
  DnssecState,
  DomainTree,
  DsRecord,
  EditResult,
  Finding,
  GenerateMode,
  GenerateOverrideMode,
  GeneratePairedPreview,
  GeneratePreviewResult,
  GeneratePreviewRRset,
  GeneratePreviewSource,
  GenerateRule,
  GenerateRuleCreateResult,
  GenerateRuleList,
  GenerateRuleStatus,
  GenerateSamplePosition,
  GenerateSampleRecord,
  GenerateWarning,
  GenerateWarningCode,
  GeneratedSecretResponse,
  GeoipStatus,
  GroupCompositionWarning,
  GroupEditResult,
  GroupHistoryBatch,
  GroupHistoryChange,
  GroupLinkResult,
  GroupPermission,
  GroupRole,
  GroupRRset,
  GroupSecretStatus,
  GroupTargetOutcome,
  GroupTree,
  GroupTreeRecord,
  GroupZoneImpact,
  GroupZoneLink,
  HistoryChange,
  ImportZoneResult,
  ImportZoneWarning,
  KeyPolicyPublic,
  KeysSummary,
  ManagedKey,
  ManagedKeyCsrResponse,
  ManagedKeyDetail,
  ManagedKeyExportFormat,
  ManagedKeyPrivateResponse,
  ManagedKeyVersion,
  ManagedKeyVersionStatus,
  ManagedKeysSummary,
  MasterKeyRotateResponse,
  MasterKeyStatus,
  MeTenant,
  NavigationOrigin,
  NotifyACLRule,
  NotifyResult,
  NotifyTarget,
  Origin,
  Page,
  PendingCsr,
  Permission,
  PrimaryEndpoint,
  QueryEntry,
  ReauthenticateResponse,
  RecordGroup,
  Role,
  RollZoneAcmeAccountKeyResponse,
  RotatedTsigKey,
  RRset,
  RRsetValue,
  SearchMatchMode,
  SearchRecordMatch,
  SearchRecordsPage,
  SearchResultKind,
  SecretSource,
  Server,
  ServerSwitch,
  Status,
  Switch,
  SyncState,
  SystemKeysBrief,
  SystemKeysStatus,
  Tenant,
  TenantMember,
  TenantQuotas,
  TenantRole,
  TlsCertificateInstallResponse,
  TlsExportFormat,
  TlsExportTarget,
  TlsKeyExportResponse,
  TlsKeySummary,
  TlsSource,
  TlsStatus,
  Token,
  TokenZoneViews,
  TransferACLRule,
  TransferStatus,
  TreeRecordGroupNode,
  TreeRRsetSummary,
  TreeTldNode,
  TreeViewSummary,
  TreeZoneLeaf,
  TreeZoneNode,
  TreeZoneNodeL2,
  TreeZoneNodeL3,
  TreeZoneNodeL4,
  TsigAlgorithm,
  TsigExportFormat,
  TsigKey,
  TsigKeyExportResponse,
  TsigKeyInventoryItem,
  TsigKeysSummary,
  UpdateForwardingPolicy,
  UpdateRule,
  User,
  View,
  ViewList,
  ViewPermission,
  ViewRole,
  ViewsMode,
  Warning,
  Zone,
  ZoneCapabilities,
  ZoneCertAcmeAccountInfo,
  ZoneCertAriWindow,
  ZoneCertHashes,
  ZoneCertInventoryPage,
  ZoneCertMode,
  ZoneCertProfileInfo,
  ZoneCertProfilesResponse,
  ZoneCertScope,
  ZoneCertStatus,
  ZoneCertificate,
  ZoneCertificateBundle,
  ZoneCertificateVersionDetail,
  ZoneCertificateVersionSummary,
  ZoneCertificatesSummary,
  ZoneCompact,
  ZoneKind,
  ZoneRole,
  ZoneTransferConfig,
  ZoneTree,
  ZoneTreeBranch,
  ZoneTreeNode,
  ZoneTreeNodeL2,
  ZoneTreeNodeL3,
  ZoneTreeNodeLeaf,
} from "./types";

/*
 * The form of every answer of the API. The pages trust the types of types.ts, and what does not
 * have them, sent by another version of the server or by something on the way, would stop the
 * whole page in the middle of drawing it. So nothing gets in without passing here: client.ts
 * refuses an answer that does not, and problem.ts leaves out that part of an error.
 *
 * The compiler asks for a check of each field of contract.ts, with its type, and refuses one of a
 * field that the contract does not have. Fields that come and are not known are accepted: they are
 * of a newer version.
 */

export type Check<T> = (value: unknown) => value is T;

type Fields = Record<string, unknown>;

export const isObject = (value: unknown): value is Fields =>
  typeof value === "object" && value !== null && !Array.isArray(value);
export const isString = (value: unknown): value is string => typeof value === "string";
/** A text that the contract leaves only printable ASCII in: that is why its type is a string. */
export const isText = (value: unknown): value is string =>
  typeof value === "string" && /^[ -~]*$/.test(value);
const isFree = (value: unknown): value is Untrusted => typeof value === "string";
export const isNumber = (value: unknown): value is number => typeof value === "number";
const isFlag = (value: unknown): value is boolean => typeof value === "boolean";
const instant =
  /^(\d{4})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])T([01]\d|2[0-3])(:[0-5]\d){2}(\.\d+)?(Z|[+-]([01]\d|2[0-3]):[0-5]\d)$/;
/**
 * An instant of RFC 3339, with its time zone and on a day that exists. What else `Date` takes for
 * one changes from browser to browser, and without the zone so does the instant. Without the
 * second 60 and the small letters that the RFC also allows, which `Date` does not have to read.
 */
export const isInstant = (value: unknown): value is string => {
  if (typeof value !== "string") return false;
  const [, year, month, day] = instant.exec(value) ?? [];
  // The calendar repeats itself every 400 years, and `Date.UTC` takes the year 50 for 1950.
  const last = new Date(Date.UTC(2000 + (Number(year) % 400), Number(month), 0)).getUTCDate();
  return Number(day) <= last;
};
/** The answer of what has nothing to say (204). */
export const isNothing = (value: unknown): value is undefined => value === undefined;

const orNull =
  <T>(check: Check<T>): Check<T | null> =>
  (value): value is T | null =>
    value === null || check(value);

const optional =
  <T>(check: Check<T>): Check<T | undefined> =>
  (value): value is T | undefined =>
    value === undefined || check(value);

const isDnssecAlgorithm: Check<8 | 10 | 13 | 14 | 15 | 16> = (
  value,
): value is 8 | 10 | 13 | 14 | 15 | 16 =>
  value === 8 || value === 10 || value === 13 || value === 14 || value === 15 || value === 16;

const listOf =
  <T>(check: Check<T>): Check<T[]> =>
  (value): value is T[] =>
    Array.isArray(value) && value.every(check);

/** One of these words: the pages have a text for each, and none for another one. */
const oneOf = <T extends string>(words: Record<T, true>): Check<T> => {
  const known = new Set(Object.keys(words));
  return (value): value is T => typeof value === "string" && known.has(value);
};

function objectOf<T>(fields: { [K in keyof T]-?: Check<T[K]> }): Check<T> {
  const checks = Object.entries<Check<unknown>>(fields);
  return (value): value is T =>
    isObject(value) && checks.every(([name, check]) => check(value[name]));
}

const pageOf = <T>(item: Check<T>): Check<Page<T>> =>
  objectOf<Page<T>>({
    items: listOf(item),
    next_cursor: orNull(isText),
    total_count: optional(isNumber),
    page: optional(isNumber),
    per_page: optional(isNumber),
    total_pages: optional(isNumber),
    truncated: optional(isFlag),
  });

const isRole = oneOf<Role>({
  administrator: true,
  zone_admin: true,
  editor: true,
  viewer: true,
});
const isDefaultViewRole = oneOf<DefaultViewRole>({
  viewer: true,
  editor: true,
  zone_admin: true,
});
const isViewRole = oneOf<ViewRole>({ none: true, viewer: true, editor: true });
const isViewsMode = oneOf<ViewsMode>({ all: true, explicit: true });
const isCapabilityName = oneOf<CapabilityName>({
  manage_dnssec: true,
  manage_views: true,
  manage_transfers: true,
  manage_tsig: true,
  manage_groups_binding: true,
  manage_generate: true,
  manage_options: true,
  manage_certificates: true,
  download_certificates: true,
});
const isGroupRole = oneOf<GroupRole>({ viewer: true, editor: true, group_admin: true });
const isTenantRole = oneOf<TenantRole>({
  tenant_viewer: true,
  tenant_editor: true,
  tenant_admin: true,
});
const isZoneCapabilities = objectOf<ZoneCapabilities>({
  manage_dnssec: isFlag,
  manage_views: isFlag,
  manage_transfers: isFlag,
  manage_tsig: isFlag,
  manage_groups_binding: isFlag,
  manage_generate: isFlag,
  manage_options: isFlag,
  manage_certificates: optional(isFlag),
  download_certificates: optional(isFlag),
});
const isKeyPolicyPublic = objectOf<KeyPolicyPublic>({
  require_reauth_for_download: isFlag,
  require_encrypted_export: isFlag,
  zone_certificates_enabled: isFlag,
  zone_certificates_default_enabled: isFlag,
  allow_rsa_16384_generate: isFlag,
});
const isZoneCertificateStatus = oneOf<NonNullable<Zone["certificate_status"]>>({
  active: true,
  waiting_delegation: true,
  issuing: true,
  renewing: true,
  caa_blocked: true,
  error: true,
  disabled: true,
  paused_record_deleted: true,
});
const isViewPermission = objectOf<ViewPermission>({
  view: isText,
  role: isViewRole,
});
const isUpdateRule = objectOf<UpdateRule>({
  pattern: isFree,
  types: listOf(isText),
});
const isMeTenant = objectOf<MeTenant>({
  slug: isText,
  name: isFree,
  role: isTenantRole,
});
const isSyncState = oneOf<SyncState>({
  waiting: true,
  synchronized: true,
  delayed: true,
  partial: true,
  isolated: true,
});
const isDnssecState = oneOf<DnssecState>({
  unsigned: true,
  awaiting_ds: true,
  active: true,
  rolling: true,
  disabling: true,
});
const isOrigin = oneOf<Origin>({
  web: true,
  api: true,
  mcp: true,
  dns_update: true,
  cli: true,
  server: true,
});

const account = {
  username: isFree,
  email: orNull(isFree),
  administrator: isFlag,
  must_change_password: isFlag,
  tenants: optional(listOf(isMeTenant)),
  accessible_group_count: optional(isNumber),
  policy: optional(isKeyPolicyPublic),
};
export const isAccount = objectOf<Account>(account);
export const isUser = objectOf<User>({
  ...account,
  active: isFlag,
  created_at: isInstant,
  last_sign_in_at: orNull(isInstant),
  version: isText,
});
export const isUsers = pageOf(isUser);

export const isPermission = objectOf<Permission>({
  zone: isFree,
  role: oneOf<ZoneRole>({ none: true, viewer: true, editor: true, zone_admin: true }),
  views_mode: optional(isViewsMode),
  views: optional(listOf(isViewPermission)),
  capabilities: optional(isZoneCapabilities),
  record_rules: optional(listOf(isUpdateRule)),
  version: isText,
});
export const isPermissions = pageOf(isPermission);

export const isGroupPermission = objectOf<GroupPermission>({
  group: isText,
  role: isGroupRole,
  version: isText,
});
export const isGroupPermissions = pageOf(isGroupPermission);

const isTenantQuotas = objectOf<TenantQuotas>({
  max_zones: isNumber,
  max_rrsets: isNumber,
  max_record_groups: isNumber,
  max_views_per_zone: isNumber,
  max_zone_certificates: optional(isNumber),
});
export const isTenant = objectOf<Tenant>({
  slug: isText,
  name: isFree,
  description: isFree,
  quotas: isTenantQuotas,
  allowed_zone_suffixes: listOf(isFree),
  zone_count: isNumber,
  rrset_count: isNumber,
  record_group_count: isNumber,
  member_count: isNumber,
  created_at: isInstant,
  version: isText,
});
export const isTenants = pageOf(isTenant);

export const isTenantMember = objectOf<TenantMember>({
  tenant: isText,
  username: isFree,
  role: isTenantRole,
  version: isText,
});
export const isTenantMembers = pageOf(isTenantMember);

const onOff = { enabled: isFlag, until: orNull(isInstant) };
const isSwitch = objectOf<Switch>(onOff);
export const isServerSwitch = objectOf<ServerSwitch>({ ...onOff, version: isText });
const isWarning = objectOf<Warning>({
  code: oneOf<Warning["code"]>({
    clock_skew: true,
    incompatible_version: true,
    duplicate_identity: true,
    snapshot_failed: true,
    writes_stopped: true,
    no_administrator: true,
    certificate_not_renewed: true,
    backup_disabled: true,
    backup_failed: true,
    geoip_unavailable: true,
  }),
  detail: isFree,
});

const isGeoipStatus = objectOf<GeoipStatus>({
  configured: isFlag,
  loaded: isFlag,
  updated_at: orNull(isInstant),
});

export const isStatus = objectOf<Status>({
  server: isFree,
  state: isSyncState,
  since: isInstant,
  peers_total: isNumber,
  peers_connected: isNumber,
  pending_batches: isNumber,
  missing_secrets: isNumber,
  query_log: isSwitch,
  debug: isSwitch,
  geoip: isGeoipStatus,
  warnings: listOf(isWarning),
});

const isZoneKind = oneOf<ZoneKind>({
  primary: true,
  secondary: true,
  catalog: true,
  secondary_catalog: true,
});
const isXfrTransport = oneOf<"tcp" | "xot" | "xoq">({ tcp: true, xot: true, xoq: true });
const isNotifyTransport = oneOf<"udp" | "tcp" | "dot" | "doq">({
  udp: true,
  tcp: true,
  dot: true,
  doq: true,
});
const isPrimaryTransport = oneOf<"tcp" | "dot" | "doq">({ tcp: true, dot: true, doq: true });
const isZoneMDMode = oneOf<"disabled" | "warn" | "enforce">({
  disabled: true,
  warn: true,
  enforce: true,
});

const isTransferACLRule = objectOf<TransferACLRule>({
  cidrs: optional(listOf(isText)),
  tsig_key_names: optional(listOf(isFree)),
  transports: optional(listOf(isXfrTransport)),
  view: optional(isFree),
});

const isNotifyTarget = objectOf<NotifyTarget>({
  address: isFree,
  port: optional(isNumber),
  transport: optional(isNotifyTransport),
  tsig_key_name: optional(isFree),
});

const isPrimaryEndpoint = objectOf<PrimaryEndpoint>({
  address: isFree,
  port: optional(isNumber),
  transport: optional(isPrimaryTransport),
  tsig_key_name: optional(isFree),
  sni: optional(isFree),
  cert_sha256: optional(isFree),
});

const isNotifyACLRule = objectOf<NotifyACLRule>({
  cidrs: optional(listOf(isText)),
  tsig_key_names: optional(listOf(isFree)),
});

const isUpdateForwardingPolicy = objectOf<UpdateForwardingPolicy>({
  enabled: optional(isFlag),
  allow_cidrs: optional(listOf(isText)),
  require_tsig: optional(isFlag),
  target_primary: optional(isFree),
  transport: optional(isPrimaryTransport),
  timeout_seconds: optional(isNumber),
});

const isCatalogGroupProfile = objectOf<CatalogGroupProfile>({
  group: isFree,
  primaries: optional(listOf(isPrimaryEndpoint)),
  allow_notify: optional(listOf(isNotifyACLRule)),
  allow_transfer: optional(listOf(isTransferACLRule)),
  zonemd_validation: optional(isZoneMDMode),
  update_forwarding: optional(isUpdateForwardingPolicy),
  minimum_refresh: optional(isNumber),
  min_refresh: optional(isNumber),
  max_refresh: optional(isNumber),
  min_retry: optional(isNumber),
  max_retry: optional(isNumber),
  min_expire: optional(isNumber),
  max_expire: optional(isNumber),
});

export const isZoneTransferConfig = objectOf<ZoneTransferConfig>({
  allow_transfer: optional(listOf(isTransferACLRule)),
  also_notify: optional(listOf(isNotifyTarget)),
  notify_zone_ns: optional(isFlag),
  primaries: optional(listOf(isPrimaryEndpoint)),
  allow_notify: optional(listOf(isNotifyACLRule)),
  zonemd_validation: optional(isZoneMDMode),
  update_forwarding: optional(isUpdateForwardingPolicy),
  minimum_refresh: optional(isNumber),
  min_refresh: optional(isNumber),
  max_refresh: optional(isNumber),
  min_retry: optional(isNumber),
  max_retry: optional(isNumber),
  min_expire: optional(isNumber),
  max_expire: optional(isNumber),
  group_profiles: optional(listOf(isCatalogGroupProfile)),
  owner_catalog: optional(isFree),
  catalog_uid: optional(isFree),
});

export const isTransferStatus = objectOf<TransferStatus>({
  zone: isFree,
  kind: isZoneKind,
  serial: isNumber,
  state: oneOf<"pending" | "active" | "expired" | "error">({
    pending: true,
    active: true,
    expired: true,
    error: true,
  }),
  last_refresh: orNull(isInstant),
  last_attempt: orNull(isInstant),
  next_refresh: orNull(isInstant),
  expire_at: orNull(isInstant),
  last_error: isFree,
  zonemd_status: isFree,
  notify_failed: isNumber,
  ixfr_diffs: isNumber,
  ixfr_oldest_serial: isNumber,
  ixfr_newest_serial: isNumber,
  transfer: optional(orNull(isZoneTransferConfig)),
});

export const isNotifyResult = objectOf<NotifyResult>({
  zone: isFree,
  sent: isNumber,
  notify_failed: isNumber,
  error: optional(isFree),
});

const isCatalogMember = objectOf<CatalogMember>({
  unique_id: isFree,
  zone: isFree,
  group: optional(isFree),
});

export const isCatalogMembers = objectOf<CatalogMembers>({
  items: listOf(isCatalogMember),
  coo: isFree,
});

const isAutoPTRConfig = objectOf<AutoPTRConfig>({
  enabled: isFlag,
  prefix: optional(isFree),
  separator: optional(isFree),
  suffix: optional(isFree),
  ttl: optional(isNumber),
});

const isImportZoneWarning = objectOf<ImportZoneWarning>({
  line: optional(isNumber),
  name: optional(isFree),
  type: optional(isFree),
  message: isFree,
});

export const isImportZoneResult = objectOf<ImportZoneResult>({
  format: isText,
  imported: isNumber,
  generate_rules: optional(isNumber),
  skipped: isNumber,
  dry_run: isFlag,
  warnings: listOf(isImportZoneWarning),
});

const isGroupCompositionWarning = objectOf<GroupCompositionWarning>({
  code: oneOf<GroupCompositionWarning["code"]>({
    shadowed_by_cname: true,
    cname_conflict_suppressed: true,
    group_record_invalid: true,
    group_weights_conflict: true,
  }),
  owner: isFree,
  type: isText,
  source_group: isFree,
  message: isFree,
});

const isGenerateWarningCode = oneOf<GenerateWarningCode>({
  generate_dnssec_rsa: true,
  generate_dnssec_nsec3_white_lies: true,
  generate_xfr_not_expanded: true,
  generate_xfr_expand_limit: true,
  generate_paired_target_unavailable: true,
  generate_rule_invalid: true,
});

const isGenerateWarning = objectOf<GenerateWarning>({
  code: isGenerateWarningCode,
  rule_id: optional(orNull(isText)),
  message: isFree,
});

const isGenerateMode = oneOf<GenerateMode>({ range: true, cidr: true });
const isGenerateOverrideMode = oneOf<GenerateOverrideMode>({ rrtype: true, owner: true });
const isGenerateRuleStatus = oneOf<GenerateRuleStatus>({
  active: true,
  disabled: true,
  suspended: true,
});
const isGenerateSamplePosition = oneOf<GenerateSamplePosition>({ first: true, last: true });
const isGeneratePreviewSource = oneOf<GeneratePreviewSource>({
  explicit: true,
  generate: true,
  auto_ptr: true,
  wildcard: true,
  ent: true,
  nxdomain: true,
});

const isGenerateSampleRecord = objectOf<GenerateSampleRecord>({
  position: isGenerateSamplePosition,
  name: isFree,
  type: isText,
  ttl: isNumber,
  records: listOf(isFree),
});

export const isGenerateRule = objectOf<GenerateRule>({
  id: isText,
  zone: isFree,
  view: optional(orNull(isText)),
  priority: isNumber,
  disabled: isFlag,
  comment: optional(orNull(isFree)),
  mode: isGenerateMode,
  start: optional(isNumber),
  stop: optional(isNumber),
  step: optional(isNumber),
  lhs: optional(isFree),
  ttl: isNumber,
  type: isText,
  rhs: optional(isFree),
  cidr: optional(isText),
  template: optional(isFree),
  separator: optional(isFree),
  directive: optional(isFree),
  linked_pair: isFlag,
  linked_zone: optional(orNull(isFree)),
  linked_view: optional(orNull(isText)),
  suppress_paired_override: isFlag,
  override_mode: isGenerateOverrideMode,
  expand_in_xfr: isFlag,
  inherited_pair: isFlag,
  source_zone: optional(orNull(isFree)),
  source_view: optional(orNull(isText)),
  status: isGenerateRuleStatus,
  warning: optional(orNull(isFree)),
  range_count: isNumber,
  range_exact: isFlag,
  version: optional(orNull(isText)),
});

export const isGenerateRuleList = objectOf<GenerateRuleList>({
  items: listOf(isGenerateRule),
  warnings: listOf(isGenerateWarning),
});

export const isGenerateRuleCreateResult = objectOf<GenerateRuleCreateResult>({
  dry_run: isFlag,
  rule: isGenerateRule,
  samples: listOf(isGenerateSampleRecord),
  paired_samples: listOf(isGenerateSampleRecord),
  warnings: listOf(isGenerateWarning),
});

const isGeneratePreviewRRset = objectOf<GeneratePreviewRRset>({
  name: isFree,
  type: isText,
  ttl: isNumber,
  records: listOf(isFree),
});

const isGeneratePairedPreview = objectOf<GeneratePairedPreview>({
  zone: isFree,
  view: optional(orNull(isText)),
  qname: isFree,
  type: optional(orNull(isText)),
  source: isGeneratePreviewSource,
  nodata: isFlag,
  rrsets: listOf(isGeneratePreviewRRset),
  override_active: isFlag,
});

export const isGeneratePreviewResult = objectOf<GeneratePreviewResult>({
  qname: optional(orNull(isFree)),
  type: optional(orNull(isText)),
  source: isGeneratePreviewSource,
  nodata: isFlag,
  rrsets: listOf(isGeneratePreviewRRset),
  matched_rule_id: optional(orNull(isText)),
  inherited_pair: isFlag,
  override_active: isFlag,
  paired_override_suppressed: isFlag,
  paired_preview: optional(orNull(isGeneratePairedPreview)),
  candidate_range_count: optional(isNumber),
  candidate_range_exact: optional(isFlag),
  candidate_samples: optional(listOf(isGenerateSampleRecord)),
  candidate_paired_samples: optional(listOf(isGenerateSampleRecord)),
  candidate_warnings: optional(listOf(isGenerateWarning)),
});

export const isZone = objectOf<Zone>({
  name: isFree,
  kind: isZoneKind,
  role: isRole,
  rrset_count: isNumber,
  inactive_rrset_count: isNumber,
  serial: isNumber,
  updated_at: isInstant,
  dnssec: isDnssecState,
  query_log: isSwitch,
  ecs_enabled: isFlag,
  disabled: optional(isFlag),
  alias_of: optional(orNull(isFree)),
  template: optional(orNull(isFree)),
  auto_ptr: optional(orNull(isAutoPTRConfig)),
  confine_to_zone: optional(orNull(isFlag)),
  report_channel: optional(orNull(isFree)),
  stale_challenges: listOf(isFree),
  content_version: isText,
  version: isText,
  transfer: optional(orNull(isZoneTransferConfig)),
  record_groups: optional(listOf(isText)),
  group_warnings: optional(listOf(isGroupCompositionWarning)),
  generate_rule_count: optional(isNumber),
  generate_warnings: optional(listOf(isGenerateWarning)),
  tenant_id: optional(orNull(isText)),
  default_view_role: optional(orNull(isDefaultViewRole)),
  accessible_views: optional(listOf(isText)),
  capabilities: optional(isZoneCapabilities),
  dns01_enabled: optional(isFlag),
  certificate_status: optional(orNull(isZoneCertificateStatus)),
});
export const isZones = pageOf(isZone);
export const isCreatedZones = objectOf<CreatedZones>({ items: listOf(isZone) });

const value = { ttl: isNumber, records: listOf(isFree) };
export const isRRset = objectOf<RRset>({
  ...value,
  name: isFree,
  type: isText,
  active: isFlag,
  editable: isFlag,
  disabled: optional(isFlag),
  comment: optional(isFree),
  expires_at: optional(orNull(isInstant)),
  auto_hints: optional(isFlag),
  auto_certificate: optional(isFlag),
  certificate_key_id: optional(isText),
  certificate_profile: optional(isText),
  certificate_extra_sans: optional(listOf(isFree)),
  weights: optional(listOf(isNumber)),
  origin: optional(
    oneOf<NonNullable<RRset["origin"]>>({ direct: true, group: true, template: true }),
  ),
  source_group: optional(isText),
  merged_from: optional(listOf(isText)),
  overridden: optional(isFlag),
  merge: optional(isFlag),
  override_groups: optional(isFlag),
  inactive_reason: orNull(
    oneOf<NonNullable<RRset["inactive_reason"]>>({ superseded: true, not_accepted: true }),
  ),
  version: isText,
  updated_at: isInstant,
  updated_by: orNull(isFree),
  superseded_by: listOf(isText),
  supersedes: listOf(isText),
});
export const isRRsets = pageOf(isRRset);

export const isView = objectOf<View>({
  name: isText,
  priority: isNumber,
  networks: listOf(isText),
  countries: listOf(isText),
  private: isFlag,
  sets: isNumber,
  inactive: isNumber,
  record_groups: optional(listOf(isText)),
  group_warnings: optional(listOf(isGroupCompositionWarning)),
  generate_rule_count: optional(isNumber),
  generate_warnings: optional(listOf(isGenerateWarning)),
  role: optional(isDefaultViewRole),
  version: isText,
});
export const isViewList = objectOf<ViewList>({ items: listOf(isView) });

const isValue = objectOf<RRsetValue>(value);
const isHistoryChange = objectOf<HistoryChange>({
  item: oneOf<HistoryChange["item"]>({ rrset: true, zone: true, dnssec: true }),
  action: oneOf<HistoryChange["action"]>({ created: true, changed: true, deleted: true }),
  name: orNull(isFree),
  type: orNull(isText),
  before: orNull(isValue),
  after: orNull(isValue),
  applied: isFlag,
});
export const isBatch = objectOf<Batch>({
  id: isText,
  time: isInstant,
  author: isFree,
  origin: isOrigin,
  server: isFree,
  changes: listOf(isHistoryChange),
});
export const isBatches = pageOf(isBatch);
const isFinding = objectOf<Finding>({
  index: orNull(isNumber),
  field: orNull(isText),
  name: orNull(isFree),
  type: orNull(isText),
  detail: isFree,
});
export const isEditResult = objectOf<EditResult>({
  batch: orNull(isText),
  changes: listOf(isHistoryChange),
  problems: listOf(isFinding),
  warnings: listOf(isFinding),
  content_version: isText,
});

export const isRecordGroup = objectOf<RecordGroup>({
  name: isText,
  description: isFree,
  disabled: isFlag,
  allow_apex_ns: isFlag,
  rrset_count: isNumber,
  inactive_rrset_count: isNumber,
  zone_count: isNumber,
  created_at: isInstant,
  updated_at: isInstant,
  content_version: isText,
  version: isText,
  tenant_id: optional(orNull(isText)),
  role: optional(isGroupRole),
});
export const isRecordGroups = pageOf(isRecordGroup);

export const isGroupRRset = objectOf<GroupRRset>({
  ...value,
  name: isFree,
  type: isText,
  merge: isFlag,
  disabled: isFlag,
  active: isFlag,
  editable: isFlag,
  comment: optional(isFree),
  expires_at: optional(orNull(isInstant)),
  auto_hints: optional(isFlag),
  weights: optional(listOf(isNumber)),
  inactive_reason: orNull(
    oneOf<NonNullable<GroupRRset["inactive_reason"]>>({ superseded: true, not_accepted: true }),
  ),
  version: isText,
  updated_at: isInstant,
  updated_by: orNull(isFree),
  superseded_by: listOf(isText),
  supersedes: listOf(isText),
});
export const isGroupRRsets = pageOf(isGroupRRset);

const isGroupHistoryChange = objectOf<GroupHistoryChange>({
  item: oneOf<GroupHistoryChange["item"]>({ record_group: true, group_rrset: true }),
  action: oneOf<GroupHistoryChange["action"]>({ created: true, changed: true, deleted: true }),
  name: orNull(isFree),
  type: orNull(isText),
  before: orNull(isValue),
  after: orNull(isValue),
  applied: isFlag,
});
const isGroupHistoryBatch = objectOf<GroupHistoryBatch>({
  id: isText,
  time: isInstant,
  author: isFree,
  origin: isOrigin,
  server: isFree,
  changes: listOf(isGroupHistoryChange),
});
export const isGroupHistory = pageOf(isGroupHistoryBatch);

const isGroupZoneImpact = objectOf<GroupZoneImpact>({
  zone: isFree,
  view: orNull(isText),
  warnings: listOf(isGroupCompositionWarning),
  problems: listOf(isFinding),
});
export const isGroupEditResult = objectOf<GroupEditResult>({
  batch: orNull(isText),
  changes: listOf(isGroupHistoryChange),
  problems: listOf(isFinding),
  warnings: listOf(isFinding),
  impacted_zones_count: isNumber,
  impacted_zones: listOf(isGroupZoneImpact),
  content_version: isText,
});

const isGroupZoneLink = objectOf<GroupZoneLink>({
  zone: isFree,
  view: orNull(isText),
  position: isNumber,
});
export const isGroupZones = pageOf(isGroupZoneLink);

const isGroupTargetOutcome = objectOf<GroupTargetOutcome>({
  zone: isFree,
  view: orNull(isText),
  record_groups: listOf(isText),
});
export const isGroupLinkResult = objectOf<GroupLinkResult>({
  group: isText,
  batch: isText,
  materialized: optional(isFlag),
  targets: listOf(isGroupTargetOutcome),
});

const isDenial = oneOf<Denial>({ nsec3: true, nsec: true });
const isDnssecPrivateStatus = oneOf<DnssecPrivateStatus>({
  present: true,
  missing: true,
  lost: true,
});
const isDnssecDsState = oneOf<DnssecDsState>({
  unpublished: true,
  published: true,
  removed: true,
});
const isDnssecExportFormat = oneOf<DnssecExportFormat>({
  pkcs8_encrypted_pem: true,
  pkcs8_pem: true,
  bind_private: true,
});
const isDsRecord = objectOf<DsRecord>({
  key_tag: isNumber,
  algorithm: isNumber,
  digest_type: isNumber,
  digest: isText,
  use: oneOf<DsRecord["use"]>({ current: true, new: true }),
  record: isText,
});
export const isDnssec = objectOf<Dnssec>({
  state: isDnssecState,
  denial: orNull(isDenial),
  next_denial: orNull(isDenial),
  next_step: orNull(
    oneOf<NonNullable<Dnssec["next_step"]>>({
      publish_ds: true,
      wait_alg_sig: true,
      wait_zone_ttl: true,
      replace_ds: true,
      wait_ds_ttl: true,
      wait_alg_retire: true,
      remove_ds: true,
    }),
  ),
  allowed_actions: listOf(
    oneOf<DnssecAction>({
      enable: true,
      "confirm-ds": true,
      "roll-key": true,
      cancel: true,
      disable: true,
      "confirm-ds-removed": true,
      "set-denial": true,
    }),
  ),
  keys: listOf(
    objectOf<DnssecKey>({
      id: isText,
      key_tag: isNumber,
      algorithm: optional(isDnssecAlgorithm),
      key_bits: optional(isNumber),
      state: oneOf<DnssecKey["state"]>({
        active: true,
        incoming: true,
        outgoing: true,
        spare: true,
      }),
      private_status: optional(isDnssecPrivateStatus),
      created_at: isInstant,
      dnskey: isText,
    }),
  ),
  ds: listOf(isDsRecord),
  warnings: listOf(isFinding),
  wait_until: orNull(isInstant),
  version: isText,
});

export const isDnssecKeyExportResponse = objectOf<DnssecKeyExportResponse>({
  id: isText,
  zone: isFree,
  key_tag: isNumber,
  algorithm: isDnssecAlgorithm,
  key_bits: isNumber,
  format: isDnssecExportFormat,
  filename_base: isText,
  private_key: isFree,
  public_key: orNull(isFree),
});

const isDnssecKeyInventoryItem = objectOf<DnssecKeyInventoryItem>({
  id: isText,
  zone: isFree,
  key_tag: isNumber,
  algorithm: isDnssecAlgorithm,
  key_bits: isNumber,
  role: oneOf<DnssecKeyInventoryItem["role"]>({
    active: true,
    incoming: true,
    outgoing: true,
    spare: true,
  }),
  ds_state: isDnssecDsState,
  ds_records: listOf(isDsRecord),
  dnskey: isText,
  private_status: isDnssecPrivateStatus,
  created_at: isInstant,
});
export const isDnssecKeyInventory = pageOf(isDnssecKeyInventoryItem);

const isTokenZoneViews = objectOf<TokenZoneViews>({
  zone: isFree,
  views: listOf(isText),
});

const credential = {
  id: isText,
  acme_only: isFlag,
  acme_name: orNull(isFree),
  rules: optional(orNull(listOf(isUpdateRule))),
  created_at: isInstant,
  expires_at: orNull(isInstant),
  version: isText,
};
const isToken = objectOf<Token>({
  ...credential,
  name: isFree,
  role: isRole,
  zones: orNull(listOf(isFree)),
  views: optional(orNull(listOf(isTokenZoneViews))),
  all_record_groups: optional(isFlag),
  record_groups: optional(orNull(listOf(isText))),
  capabilities: optional(orNull(listOf(isCapabilityName))),
  manage_keys: isFlag,
  export_private_keys: isFlag,
  download_zone_certificates: optional(isFlag),
  certificates: optional(orNull(listOf(isText))),
  last_used_at: orNull(isInstant),
});
export const isTokens = pageOf(isToken);
export const isCreatedToken = objectOf<CreatedToken>({ token: isToken, secret: isFree });

const isTsigAlgorithm = oneOf<TsigAlgorithm>({ "hmac-sha256": true, "hmac-sha512": true });
const isTsigExportFormat = oneOf<TsigExportFormat>({ base64: true, bind_conf: true });
const tsigKeyFields = {
  ...credential,
  name: isText,
  key_name: isFree,
  algorithm: isTsigAlgorithm,
  owner: isFree,
  allow_transfer_eligible: isFlag,
  private_status: optional(
    oneOf<NonNullable<TsigKey["private_status"]>>({ present: true, missing: true }),
  ),
};
export const isTsigKey = objectOf<TsigKey>(tsigKeyFields);
export const isTsigKeys = pageOf(isTsigKey);
export const isCreatedTsigKey = objectOf<CreatedTsigKey>({ tsig_key: isTsigKey, secret: isFree });
export const isRotatedTsigKey = objectOf<RotatedTsigKey>({ tsig_key: isTsigKey, secret: isFree });
export const isTsigKeyExportResponse = objectOf<TsigKeyExportResponse>({
  id: isText,
  name: isText,
  key_name: isFree,
  zone: isFree,
  algorithm: isTsigAlgorithm,
  format: isTsigExportFormat,
  secret: orNull(isFree),
  bind_conf: orNull(isFree),
});
export const isTsigKeyInventory = pageOf(
  objectOf<TsigKeyInventoryItem>({
    ...tsigKeyFields,
    zone: isFree,
  }),
);

export const isReauthenticateResponse = objectOf<ReauthenticateResponse>({
  reauthenticated_until: isInstant,
});

const isTlsSource = oneOf<TlsSource>({ none: true, file: true, acme: true, managed: true });
const isSecretSource = oneOf<SecretSource>({ none: true, config: true, env: true, file: true });

export const isPendingCsr = objectOf<PendingCsr>({
  common_name: isFree,
  sans: listOf(isFree),
  key_algorithm: isText,
  key_bits: isNumber,
  created_at: isInstant,
  csr_pem: isFree,
});
export const isTlsCsrResponse = isPendingCsr;

const isAcmeAccountStatus = objectOf<AcmeAccountStatus>({
  enabled: isFlag,
  directory: isFree,
  account_url: orNull(isFree),
  email: orNull(isFree),
  account_key_thumbprint: orNull(isText),
});

export const isTlsStatus = objectOf<TlsStatus>({
  present: isFlag,
  source: isTlsSource,
  subject: orNull(isFree),
  sans: listOf(isFree),
  issuer: orNull(isFree),
  not_before: orNull(isInstant),
  not_after: orNull(isInstant),
  key_algorithm: orNull(isText),
  key_bits: orNull(isNumber),
  sha256_fingerprint: orNull(isText),
  chain_pem: orNull(isFree),
  renewal_failing: isFlag,
  last_error: orNull(isFree),
  last_attempt: orNull(isInstant),
  pending_csr: orNull(isPendingCsr),
  acme: orNull(isAcmeAccountStatus),
});

export const isTlsCertificateInstallResponse = objectOf<TlsCertificateInstallResponse>({
  tls: isTlsStatus,
  warnings: listOf(isFree),
});

export const isTlsKeyExportResponse = objectOf<TlsKeyExportResponse>({
  target: oneOf<TlsExportTarget>({ tls: true, acme: true }),
  format: oneOf<TlsExportFormat>({ pkcs8_encrypted_pem: true, pkcs8_pem: true }),
  private_key_pem: isFree,
  chain_pem: orNull(isFree),
});

export const isAcmeAccountRollResponse = objectOf<AcmeAccountRollResponse>({
  account_key_thumbprint: isText,
  tls: isTlsStatus,
});

const isMasterKeyStatus = objectOf<MasterKeyStatus>({
  fingerprint: isText,
  rotated_at: isInstant,
  encrypted_secrets: isNumber,
  recent_backup: isFlag,
  last_backup_at: orNull(isInstant),
});
const isBackupKeyStatus = objectOf<BackupKeyStatus>({
  configured: isFlag,
  source: isSecretSource,
  fingerprint: orNull(isText),
});
const isGroupSecretStatus = objectOf<GroupSecretStatus>({
  configured: isFlag,
  source: isSecretSource,
  has_previous: isFlag,
  peers_current: isNumber,
  peers_previous: isNumber,
  writable: isFlag,
});
export const isSystemKeysStatus = objectOf<SystemKeysStatus>({
  master_key: isMasterKeyStatus,
  backup_key: isBackupKeyStatus,
  group_secret: isGroupSecretStatus,
});

export const isGeneratedSecretResponse = objectOf<GeneratedSecretResponse>({
  hex: isFree,
  base64: isFree,
  length_bytes: isNumber,
});

export const isMasterKeyRotateResponse = objectOf<MasterKeyRotateResponse>({
  fingerprint: isText,
  rotated_at: isInstant,
  encrypted_secrets: isNumber,
});

const isDnssecKeysSummary = objectOf<DnssecKeysSummary>({
  zones: isNumber,
  keys: isNumber,
  missing_private: isNumber,
  lost_private: isNumber,
});
const isTsigKeysSummary = objectOf<TsigKeysSummary>({
  accessible: isFlag,
  zones: isNumber,
  keys: isNumber,
  missing_private: isNumber,
  expiring_soon: isNumber,
});
const isTlsKeySummary = objectOf<TlsKeySummary>({
  present: isFlag,
  source: isTlsSource,
  not_after: orNull(isInstant),
  sha256_fingerprint: orNull(isText),
  renewal_failing: isFlag,
  has_pending_csr: isFlag,
  acme_enabled: isFlag,
});
const isSystemKeysBrief = objectOf<SystemKeysBrief>({
  master_key_fingerprint: isText,
  encrypted_secrets: isNumber,
  backup_key_configured: isFlag,
  group_secret_configured: isFlag,
  group_secret_rotating: isFlag,
});
const isZoneCertificatesSummary = objectOf<ZoneCertificatesSummary>({
  zones: isNumber,
  total: isNumber,
  active: isNumber,
  pending: isNumber,
  error: isNumber,
});
const isManagedKeysSummary = objectOf<ManagedKeysSummary>({
  total: isNumber,
  zone: isNumber,
  global: isNumber,
  post_quantum: isNumber,
});
export const isKeysSummary = objectOf<KeysSummary>({
  dnssec: isDnssecKeysSummary,
  tsig: isTsigKeysSummary,
  tls: orNull(isTlsKeySummary),
  system: orNull(isSystemKeysBrief),
  zone_certificates: optional(isZoneCertificatesSummary),
  managed_keys: optional(isManagedKeysSummary),
  policy: optional(isKeyPolicyPublic),
});

export const isServers = pageOf(
  objectOf<Server>({
    id: isText,
    name: isFree,
    self: isFlag,
    state: orNull(isSyncState),
    addresses: listOf(isFree),
    software: isFree,
    connected: isFlag,
    since: isInstant,
    last_confirmed_at: orNull(isInstant),
    pending_batches: isNumber,
    lag_ms: orNull(isNumber),
    warnings: listOf(isWarning),
    version: isText,
  }),
);

const isTransport = oneOf<QueryEntry["transport"]>({
  udp: true,
  tcp: true,
  dot: true,
  doh: true,
  "doh-h3": true,
  doq: true,
});

export const isQueryLog = pageOf(
  objectOf<QueryEntry>({
    time: isInstant,
    server: isFree,
    client: isText,
    port: isNumber,
    transport: isTransport,
    zone: orNull(isFree),
    name: isFree,
    type: isText,
    rcode: isText,
    size: isNumber,
    duration_us: isNumber,
    view: orNull(isText),
    ecs: orNull(isText),
  }),
);

export const isAudit = pageOf(
  objectOf<AuditEntry>({
    id: isText,
    time: isInstant,
    account: orNull(isFree),
    ip: orNull(isText),
    origin: isOrigin,
    action: isText,
    target: isFree,
    detail: orNull(isFree),
  }),
);
export const isAccessLog = pageOf(
  objectOf<AccessEntry>({
    id: isText,
    time: isInstant,
    account: orNull(isFree),
    ip: isText,
    method: isText,
    route: isFree,
    status: isNumber,
  }),
);

// --- F22 Navigation: Compact zones, Domain Tree, and Global Search ---

export const isZoneCompact = objectOf<ZoneCompact>({
  name: isFree,
  kind: isZoneKind,
  role: isRole,
  rrset_count: isNumber,
  inactive_rrset_count: isNumber,
  dnssec: isDnssecState,
  disabled: isFlag,
  generate_rule_count: isNumber,
  record_groups: listOf(isText),
  tenant_id: orNull(isText),
  default_view_role: orNull(isDefaultViewRole),
  accessible_views: listOf(isText),
  version: isText,
  updated_at: isInstant,
});
export const isZonesCompact = pageOf(isZoneCompact);

const isNavigationOrigin = oneOf<NavigationOrigin>({
  direct: true,
  group: true,
  generate: true,
  template: true,
});
const isSearchMatchMode = oneOf<SearchMatchMode>({
  auto: true,
  exact: true,
  substring: true,
  wildcard: true,
  regex: true,
});
const isSearchResultKind = oneOf<SearchResultKind>({
  zone_record: true,
  group_record: true,
});

const treeZoneLeafFields = {
  name: isFree,
  kind: isZoneKind,
  role: isRole,
  dnssec: isDnssecState,
  disabled: isFlag,
  rrset_count: isNumber,
  generate_rule_count: isNumber,
  record_groups: listOf(isText),
  default_view_role: orNull(isDefaultViewRole),
  accessible_views: listOf(isText),
  tenant_id: orNull(isText),
};
const isTreeZoneLeaf = objectOf<TreeZoneLeaf>(treeZoneLeafFields);
const isTreeZoneNodeL4 = objectOf<TreeZoneNodeL4>({
  ...treeZoneLeafFields,
  subzones: optional(listOf(isTreeZoneLeaf)),
});
const isTreeZoneNodeL3 = objectOf<TreeZoneNodeL3>({
  ...treeZoneLeafFields,
  subzones: optional(listOf(isTreeZoneNodeL4)),
});
const isTreeZoneNodeL2 = objectOf<TreeZoneNodeL2>({
  ...treeZoneLeafFields,
  subzones: optional(listOf(isTreeZoneNodeL3)),
});
const isTreeZoneNode = objectOf<TreeZoneNode>({
  ...treeZoneLeafFields,
  subzones: optional(listOf(isTreeZoneNodeL2)),
});
const isTreeTldNode = objectOf<TreeTldNode>({
  tld: isFree,
  zone_count: isNumber,
  zones: listOf(isTreeZoneNode),
});
const isTreeRecordGroupNode = objectOf<TreeRecordGroupNode>({
  name: isText,
  description: isFree,
  disabled: isFlag,
  rrset_count: isNumber,
  zone_count: isNumber,
  role: optional(isGroupRole),
  tenant_id: orNull(isText),
});
export const isDomainTree = objectOf<DomainTree>({
  tlds: listOf(isTreeTldNode),
  record_groups: listOf(isTreeRecordGroupNode),
  total_zones: isNumber,
  total_groups: isNumber,
});

const isTreeViewSummary = objectOf<TreeViewSummary>({
  name: isText,
  is_default: isFlag,
  role: isDefaultViewRole,
  priority: optional(isNumber),
  rrset_count: isNumber,
  generate_rule_count: isNumber,
  record_groups: listOf(isText),
});
const isTreeRRsetSummary = objectOf<TreeRRsetSummary>({
  type: isText,
  ttl: isNumber,
  record_count: isNumber,
  preview: listOf(isFree),
  active: isFlag,
  disabled: isFlag,
  origin: isNavigationOrigin,
  source_group: orNull(isText),
  merged_from: optional(listOf(isText)),
  overridden: isFlag,
});
const zoneTreeNodeLeafFields = {
  label: isFree,
  relative_name: isFree,
  fqdn: isFree,
  has_children: isFlag,
  child_count: isNumber,
  rrset_count: isNumber,
  own_rrset_count: isNumber,
  group_rrset_count: isNumber,
  records: listOf(isTreeRRsetSummary),
  next_cursor: orNull(isText),
};
const isZoneTreeNodeLeaf = objectOf<ZoneTreeNodeLeaf>(zoneTreeNodeLeafFields);
const isZoneTreeNodeL3 = objectOf<ZoneTreeNodeL3>({
  ...zoneTreeNodeLeafFields,
  children: optional(listOf(isZoneTreeNodeLeaf)),
});
const isZoneTreeNodeL2 = objectOf<ZoneTreeNodeL2>({
  ...zoneTreeNodeLeafFields,
  children: optional(listOf(isZoneTreeNodeL3)),
});
const isZoneTreeNode = objectOf<ZoneTreeNode>({
  ...zoneTreeNodeLeafFields,
  children: optional(listOf(isZoneTreeNodeL2)),
});
const isZoneTreeBranch = objectOf<ZoneTreeBranch>({
  view: orNull(isText),
  prefix: isFree,
  disabled: isFlag,
  total_children: isNumber,
  next_cursor: orNull(isText),
  children: listOf(isZoneTreeNode),
  records: listOf(isTreeRRsetSummary),
  generate_rule_count: isNumber,
  linked_groups: listOf(isText),
});
export const isZoneTree = objectOf<ZoneTree>({
  zone: isFree,
  kind: isZoneKind,
  role: isRole,
  dnssec: isDnssecState,
  disabled: isFlag,
  default_view_role: orNull(isDefaultViewRole),
  views: listOf(isTreeViewSummary),
  linked_groups: listOf(isText),
  generate_rule_count: isNumber,
  branch: orNull(isZoneTreeBranch),
});

const isGroupTreeRecord = objectOf<GroupTreeRecord>({
  name: isFree,
  type: isText,
  ttl: isNumber,
  records: listOf(isFree),
  merge: isFlag,
  disabled: isFlag,
  active: isFlag,
});
export const isGroupTree = objectOf<GroupTree>({
  group: isRecordGroup,
  records: listOf(isGroupTreeRecord),
  total_records: isNumber,
  next_cursor: orNull(isText),
  linked_zones: listOf(isGroupZoneLink),
});

export const isSearchRecordMatch = objectOf<SearchRecordMatch>({
  kind: isSearchResultKind,
  fqdn: orNull(isFree),
  name: isFree,
  type: isText,
  ttl: isNumber,
  records: listOf(isFree),
  zone: orNull(isFree),
  view: orNull(isText),
  origin: isNavigationOrigin,
  source_group: orNull(isText),
  merged_from: optional(listOf(isText)),
  overridden: isFlag,
  generate_rule_id: orNull(isText),
  inherited_pair: optional(isFlag),
  active: isFlag,
  disabled: isFlag,
  exact_match: optional(isFlag),
  matched_on: optional(oneOf<"name" | "value" | "both">({ name: true, value: true, both: true })),
});
export const isSearchRecordsPage = objectOf<SearchRecordsPage>({
  items: listOf(isSearchRecordMatch),
  total_count: isNumber,
  page: optional(isNumber),
  per_page: optional(isNumber),
  total_pages: optional(isNumber),
  next_cursor: orNull(isText),
  truncated: isFlag,
  effective_match_mode: isSearchMatchMode,
});

// --- F23 Zone Certificates and Managed Asymmetric / PQC Keys ---

const isZoneCertMode = oneOf<ZoneCertMode>({ acme: true, manual: true });
const isZoneCertScope = oneOf<ZoneCertScope>({ zone: true, record: true });
const isZoneCertStatus = oneOf<ZoneCertStatus>({
  disabled: true,
  waiting_delegation: true,
  issuing: true,
  active: true,
  renewing: true,
  error: true,
  caa_blocked: true,
  paused_record_deleted: true,
});
const isManagedKeyVersionStatus = oneOf<ManagedKeyVersionStatus>({
  staged: true,
  active: true,
  retired: true,
  compromised: true,
});
const isManagedKeyExportFormat = oneOf<ManagedKeyExportFormat>({
  pkcs8_pem: true,
  pkcs8_encrypted_pem: true,
});

const isZoneCertHashes = objectOf<ZoneCertHashes>({
  bundle_sha256: optional(isText),
  certificate_sha256: optional(isText),
  fullchain_sha256: optional(isText),
  intermediate_sha256: optional(isText),
  private_key_sha256: optional(isText),
  public_key_sha256: optional(isText),
});

const isZoneCertAriWindow = objectOf<ZoneCertAriWindow>({
  cert_id: optional(isFree),
  start: isInstant,
  end: isInstant,
  explanation_url: optional(isFree),
  fetched_at: optional(orNull(isInstant)),
  retry_after: optional(orNull(isInstant)),
  selected_at: optional(orNull(isInstant)),
});

export const isZoneCertificate = objectOf<ZoneCertificate>({
  zone: isFree,
  cert_id: isText,
  scope: isZoneCertScope,
  record_name: optional(orNull(isFree)),
  mode: isZoneCertMode,
  enabled: isFlag,
  dns01_enabled: isFlag,
  profile: optional(orNull(isFree)),
  acme_profile: optional(orNull(isFree)),
  include_apex: isFlag,
  include_wildcard: isFlag,
  extra_sans: optional(listOf(isFree)),
  key_id: optional(orNull(isFree)),
  key_is_global: optional(isFlag),
  key_version: optional(isNumber),
  key_algorithm: optional(orNull(isFree)),
  rotate_on_renew: isFlag,
  status: isZoneCertStatus,
  current_version: isNumber,
  sans: listOf(isFree),
  issuer: optional(orNull(isFree)),
  serial: optional(orNull(isFree)),
  not_before: optional(orNull(isInstant)),
  not_after: optional(orNull(isInstant)),
  hashes: optional(orNull(isZoneCertHashes)),
  etag: optional(orNull(isFree)),
  last_error: optional(orNull(isFree)),
  last_error_code: optional(orNull(isFree)),
  failure_count: optional(isNumber),
  last_attempt_at: optional(orNull(isInstant)),
  next_attempt_at: optional(orNull(isInstant)),
  ari_window: optional(orNull(isZoneCertAriWindow)),
  created_at: optional(orNull(isInstant)),
  updated_at: optional(orNull(isInstant)),
  version: optional(orNull(isText)),
});
export const isZoneCertificates = pageOf(isZoneCertificate);

export const isZoneCertificateBundle = objectOf<ZoneCertificateBundle>({
  zone: isFree,
  cert_id: isText,
  cert_version: isNumber,
  mode: isZoneCertMode,
  key_id: isText,
  key_version: isNumber,
  key_algorithm: isFree,
  sans: listOf(isFree),
  issuer: isFree,
  serial: isFree,
  not_before: optional(orNull(isInstant)),
  not_after: optional(orNull(isInstant)),
  private_key: isFree,
  public_key: isFree,
  certificate: isFree,
  intermediate: isFree,
  fullchain: isFree,
  hashes: isZoneCertHashes,
  sha256sums: isFree,
  etag: isFree,
});

const zoneCertVersionSummaryFields = {
  zone: isFree,
  cert_id: isText,
  version: isNumber,
  mode: isZoneCertMode,
  profile: optional(orNull(isFree)),
  acme_profile: optional(orNull(isFree)),
  key_id: isText,
  key_is_global: optional(isFlag),
  key_version: isNumber,
  key_algorithm: isFree,
  sans: listOf(isFree),
  issuer: isFree,
  serial: isFree,
  not_before: optional(orNull(isInstant)),
  not_after: optional(orNull(isInstant)),
  issued_at: optional(orNull(isInstant)),
  replaced_at: optional(orNull(isInstant)),
  revoked_at: optional(orNull(isInstant)),
  revocation_reason: optional(orNull(isFree)),
  hashes: isZoneCertHashes,
  etag: isFree,
};
export const isZoneCertificateVersionSummary = objectOf<ZoneCertificateVersionSummary>(
  zoneCertVersionSummaryFields,
);
export const isZoneCertificateHistory = pageOf(isZoneCertificateVersionSummary);

export const isZoneCertificateVersionDetail = objectOf<ZoneCertificateVersionDetail>({
  ...zoneCertVersionSummaryFields,
  private_key: optional(orNull(isFree)),
  public_key: isFree,
  certificate: isFree,
  intermediate: isFree,
  fullchain: isFree,
  sha256sums: isFree,
});

const isZoneCertAcmeAccountInfo = objectOf<ZoneCertAcmeAccountInfo>({
  profile: isText,
  directory: isFree,
  account_url: optional(orNull(isFree)),
  email: optional(orNull(isFree)),
  algorithm: isFree,
  thumbprint: optional(orNull(isFree)),
  key_version: isNumber,
  private_missing: isFlag,
  created_at: optional(orNull(isInstant)),
  updated_at: optional(orNull(isInstant)),
  key_rolled_at: optional(orNull(isInstant)),
});

export const isZoneCertInventoryPage = objectOf<ZoneCertInventoryPage>({
  items: listOf(isZoneCertificate),
  accounts: listOf(isZoneCertAcmeAccountInfo),
  next_cursor: orNull(isText),
  total_count: optional(isNumber),
  page: optional(isNumber),
  per_page: optional(isNumber),
  total_pages: optional(isNumber),
  truncated: optional(isFlag),
});

const isAsymmetricAlgorithmInfo = objectOf<AsymmetricAlgorithmInfo>({
  algorithm: isFree,
  family: isFree,
  key_bits: isNumber,
  can_sign: isFlag,
  post_quantum: isFlag,
  hybrid: isFlag,
  rfc: isFree,
});

const isZoneCertProfileInfo = objectOf<ZoneCertProfileInfo>({
  name: isText,
  directory: isFree,
  email: optional(orNull(isFree)),
  accept_terms: isFlag,
  acme_profile: optional(orNull(isFree)),
  preferred_chain: optional(orNull(isFree)),
  challenge_type: oneOf<ZoneCertProfileInfo["challenge_type"]>({
    "dns-01": true,
    "dns-account-01": true,
    "dns-persist-01": true,
  }),
  caa_identities: listOf(isFree),
  account_key_algorithm: isFree,
  default_key_algorithm: optional(orNull(isFree)),
  pqc_leaf_supported: isFlag,
  auto_rotate_on_ca_reject: isFlag,
  ari_enabled: isFlag,
  eab_configured: isFlag,
  account: optional(orNull(isZoneCertAcmeAccountInfo)),
});

export const isZoneCertProfilesResponse = objectOf<ZoneCertProfilesResponse>({
  enabled: isFlag,
  default_enabled: isFlag,
  default_profile: isText,
  profiles: listOf(isZoneCertProfileInfo),
  algorithms: listOf(isAsymmetricAlgorithmInfo),
  policy: isKeyPolicyPublic,
});

export const isRollZoneAcmeAccountKeyResponse = objectOf<RollZoneAcmeAccountKeyResponse>({
  profile: isText,
  thumbprint: isFree,
  account: isZoneCertAcmeAccountInfo,
});

const managedKeyFields = {
  zone: optional(orNull(isFree)),
  key_id: isText,
  global: isFlag,
  algorithm: isFree,
  key_bits: isNumber,
  usage: isFree,
  description: optional(isFree),
  current_version: isNumber,
  rotate_on_renew: isFlag,
  bindings: listOf(isFree),
  owner_record: optional(orNull(isFree)),
  public_key_pem: optional(orNull(isFree)),
  public_key_sha256: optional(orNull(isFree)),
  created_at: optional(orNull(isInstant)),
  updated_at: optional(orNull(isInstant)),
  last_rotated_at: optional(orNull(isInstant)),
  last_rotation_reason: optional(orNull(isFree)),
  version: optional(isText),
};
export const isManagedKey = objectOf<ManagedKey>(managedKeyFields);
export const isManagedKeys = pageOf(isManagedKey);

export const isManagedKeyVersion = objectOf<ManagedKeyVersion>({
  key_id: isText,
  version: isNumber,
  algorithm: isFree,
  key_bits: isNumber,
  status: isManagedKeyVersionStatus,
  public_key_pem: isFree,
  public_key_sha256: isText,
  private_key_sha256: isText,
  imported: isFlag,
  private_missing: isFlag,
  rotation_reason: optional(orNull(isFree)),
  created_at: optional(orNull(isInstant)),
  activated_at: optional(orNull(isInstant)),
  replaced_at: optional(orNull(isInstant)),
  compromised_at: optional(orNull(isInstant)),
});
export const isManagedKeyVersions = pageOf(isManagedKeyVersion);

export const isManagedKeyDetail = objectOf<ManagedKeyDetail>({
  ...managedKeyFields,
  versions: listOf(isManagedKeyVersion),
});

export const isManagedKeyPrivateResponse = objectOf<ManagedKeyPrivateResponse>({
  zone: optional(orNull(isFree)),
  key_id: isText,
  version: isNumber,
  algorithm: isFree,
  format: isManagedKeyExportFormat,
  pqc_format: optional(orNull(isFree)),
  private_key_pem: isFree,
  public_key_pem: isFree,
  public_key_sha256: isText,
  private_key_sha256: isText,
});

export const isManagedKeyCsrResponse = objectOf<ManagedKeyCsrResponse>({
  zone: optional(orNull(isFree)),
  key_id: isText,
  version: isNumber,
  algorithm: isFree,
  csr_pem: isFree,
});
