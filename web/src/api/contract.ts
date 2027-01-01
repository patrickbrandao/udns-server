/*
 * Written from openapi.yaml by web/contracttypes_test.go: do not change it by hand.
 *
 *     go test ./web -run Contract -update-contract
 *
 * A text of an answer is Untrusted (see untrusted.ts), unless its format or its pattern leaves only
 * printable ASCII in it, and it is not a secret. One of a request is Sent.
 */

import type { Sent, Untrusted } from "../untrusted";

export interface AccessEntry {
  /** Account of the credential, or `null` without a valid one. */
  account: Untrusted | null;
  id: string;
  ip: string;
  method: string;
  /** Path of the request, without its query. */
  route: Untrusted;
  status: number;
  time: string;
}

export interface AccessPage {
  items: AccessEntry[];
  next_cursor: string | null;
}

export interface Account {
  /** Number of Record Groups visible to the caller (F19). */
  accessible_group_count?: number;
  administrator: boolean;
  email: Untrusted | null;
  /** The password is temporary. */
  must_change_password: boolean;
  /** Non-sensitive server key and zone certificate policy flags (F23). */
  policy?: KeyPolicyPublic;
  /** Tenants the account belongs to and its role in each (F19). */
  tenants?: MeTenant[];
  username: Untrusted;
}

/** Result of rolling the ACME account key via RFC 8555 `keyChange`. */
export interface AcmeAccountRollResponse {
  account_key_thumbprint: string;
  tls: TlsStatus;
}

/** Public non-sensitive ACME configuration and account metadata. */
export interface AcmeAccountStatus {
  account_key_thumbprint: string | null;
  account_url: Untrusted | null;
  directory: Untrusted;
  email: Untrusted | null;
  enabled: boolean;
}

export interface AsymmetricAlgorithmInfo {
  algorithm: Untrusted;
  can_sign: boolean;
  family: Untrusted;
  hybrid: boolean;
  key_bits: number;
  post_quantum: boolean;
  rfc: Untrusted;
}

export interface AuditEntry {
  /** Who did it, or `null` when nobody was identified. */
  account: Untrusted | null;
  /** What was done, such as `user.create`. */
  action: string;
  detail: Untrusted | null;
  id: string;
  /** From where, or `null` in the command line. */
  ip: string | null;
  origin: Origin;
  /** The account, the zone, the server or other item. */
  target: Untrusted;
  time: string;
}

export interface AuditPage {
  items: AuditEntry[];
  next_cursor: string | null;
}

/** Dynamic PTR synthesis settings for a reverse zone (compatible with DNSSEC via on-the-fly RFC 4470 signing; F11, D-0072). */
export interface AutoPTRConfig {
  /** Whether dynamic PTR synthesis is active for this reverse zone. */
  enabled: boolean;
  /** Optional hostname prefix prepended to the formatted IP address. */
  prefix?: Untrusted;
  /** Separator between IP address octets or IPv6 hextets (default `-`). */
  separator?: Untrusted;
  /** Domain suffix appended to the synthesized PTR hostname, e.g. `isp.example.net`. */
  suffix?: Untrusted;
  ttl?: number;
}

/** Input settings for dynamic PTR synthesis on a reverse zone (compatible with DNSSEC via on-the-fly RFC 4470 signing; F11, D-0072). */
export interface AutoPTRConfigInput {
  /** Whether dynamic PTR synthesis is active for this reverse zone. */
  enabled: boolean;
  /** Optional hostname prefix prepended to the formatted IP address. */
  prefix?: Sent;
  /** Separator between IP address octets or IPv6 hextets (default `-`). */
  separator?: Sent;
  /** Domain suffix appended to the synthesized PTR hostname, e.g. `isp.example.net`. */
  suffix?: Sent;
  ttl?: number;
}

/** Non-sensitive status and verifier fingerprint for `backup.key`. */
export interface BackupKeyStatus {
  configured: boolean;
  fingerprint: string | null;
  source: SecretSource;
}

/** Changes made together. */
export interface Batch {
  author: Untrusted;
  changes: HistoryChange[];
  id: string;
  origin: Origin;
  /** Server where it was made. */
  server: Untrusted;
  time: string;
}

export interface BatchConflict extends Problem {
  /** The changes of the batch whose set is not in the version that was read: all of them, or the first ones when the sets have more than 1 MB together. */
  conflicts: Conflict[];
}

export interface BatchPage {
  items: Batch[];
  next_cursor: string | null;
}

export type CapabilityName = "manage_dnssec" | "manage_views" | "manage_transfers" | "manage_tsig" | "manage_groups_binding" | "manage_generate" | "manage_options" | "manage_certificates" | "download_certificates";

export interface CatalogGroupProfile {
  allow_notify?: NotifyACLRule[];
  allow_transfer?: TransferACLRule[];
  group: Untrusted;
  max_expire?: number;
  max_refresh?: number;
  max_retry?: number;
  min_expire?: number;
  min_refresh?: number;
  min_retry?: number;
  minimum_refresh?: number;
  primaries?: PrimaryEndpoint[];
  update_forwarding?: UpdateForwardingPolicy;
  zonemd_validation?: "disabled" | "warn" | "enforce";
}

export interface CatalogGroupProfileInput {
  allow_notify?: NotifyACLRuleInput[];
  allow_transfer?: TransferACLRuleInput[];
  group: Sent;
  max_expire?: number;
  max_refresh?: number;
  max_retry?: number;
  min_expire?: number;
  min_refresh?: number;
  min_retry?: number;
  minimum_refresh?: number;
  primaries?: PrimaryEndpointInput[];
  update_forwarding?: UpdateForwardingPolicyInput;
  zonemd_validation?: "disabled" | "warn" | "enforce";
}

export interface CatalogMember {
  group?: Untrusted;
  unique_id: Untrusted;
  zone: Untrusted;
}

export interface CatalogMembers {
  coo: Untrusted;
  items: CatalogMember[];
}

export interface ConfigureZoneCertRequest {
  acme_profile?: Sent | null;
  dns01_enabled?: boolean;
  enabled: boolean;
  extra_sans?: Sent[] | null;
  include_apex?: boolean;
  include_wildcard?: boolean;
  key_algorithm?: Sent | null;
  key_id?: Sent | null;
  key_is_global?: boolean;
  profile?: Sent | null;
  rotate_on_renew?: boolean;
}

export interface Conflict {
  /** The set as it is now, or `null` when it does not exist. */
  current: RRset | null;
  index: number;
  name: Untrusted;
  type: string;
}

/** Generate a new classical or PQC managed key, or import an existing private key when `private_key_pem` is provided. */
export interface CreateManagedKeyRequest {
  algorithm?: Sent | null;
  description?: Sent | null;
  key_id: string;
  owner_record?: Sent | null;
  passphrase?: Sent | null;
  private_key_pem?: Sent | null;
  rotate_on_renew?: boolean;
  usage?: Sent | null;
}

export interface CreateRecordCertRequest {
  acme_profile?: Sent | null;
  cert_id?: Sent | null;
  enabled?: boolean;
  extra_sans?: Sent[] | null;
  key_algorithm?: Sent | null;
  key_id?: Sent | null;
  key_is_global?: boolean;
  mode?: ZoneCertMode;
  profile?: Sent | null;
  record_name: Sent;
  rotate_on_renew?: boolean;
}

export interface CreatedToken {
  /** The value of the token, shown only now. */
  secret: Untrusted;
  token: Token;
}

export interface CreatedTsigKey {
  /** The secret in Base64, shown only now. */
  secret: Untrusted;
  tsig_key: TsigKey;
}

export interface CreatedZones {
  items: Zone[];
}

export interface Credentials {
  password: Sent;
  username: Sent;
}

export type DefaultViewRole = "viewer" | "editor" | "zone_admin";

export interface DeleteChange {
  name: Sent;
  op: "delete";
  /** Remove matching PTR records in hosted reverse zones when deleting A/AAAA (F10). */
  sync_ptr?: boolean;
  type: string;
  version: string;
}

export type Denial = "nsec3" | "nsec";

export interface Dnssec {
  /** The actions that apply now, for an administrator. */
  allowed_actions: DnssecAction[];
  /** How the zone proves that a name does not exist, or `null` without DNSSEC. */
  denial: Denial | null;
  /** The DS records (SHA-256 type 2 and SHA-384 type 4) that the registrar has to have: in a change of key, `current` until `new` takes its place. The ones of a new key are only here after `wait_zone_ttl`: with them before that, resolvers would refuse the zone. */
  ds: DsRecord[];
  /** All the keys of the zone, the `active` or the `incoming` one first. */
  keys: DnssecKey[];
  /** The one that is being prepared, or `null`. It takes over when it is complete. */
  next_denial: Denial | null;
  /** What is missing. `publish_ds`, `replace_ds` and `remove_ds` are for a person, at the registrar, who then confirms; `wait_alg_sig`, `wait_zone_ttl`, `wait_ds_ttl` and `wait_alg_retire` end by themselves, at `wait_until`. */
  next_step: "publish_ds" | "wait_alg_sig" | "wait_zone_ttl" | "replace_ds" | "wait_ds_ttl" | "wait_alg_retire" | "remove_ds" | null;
  state: DnssecState;
  version: string;
  /** The end of the waiting period of `next_step`, by the clock of this server: each one counts its own, only while it runs. `null` without one, and while it has not begun, because the zone is still being signed with the new key. */
  wait_until: string | null;
  /** What to look at: the answers do not have the zone signed as it should be, with the reason, or the zone is under `ip6.arpa` and uses, or would use, NSEC3, which takes much more memory there than NSEC (field `denial`). */
  warnings: Finding[];
}

export type DnssecAction = "enable" | "confirm-ds" | "roll-key" | "cancel" | "disable" | "confirm-ds-removed" | "set-denial";

export interface DnssecConflict extends Problem {
  current: Dnssec;
}

/** Confirmed registrar DS state for a DNSSEC key. */
export type DnssecDsState = "unpublished" | "published" | "removed";

export type DnssecExportFormat = "pkcs8_encrypted_pem" | "pkcs8_pem" | "bind_private";

/** A key, only with its public part. */
export interface DnssecKey {
  /** DNSSEC algorithm number (8 RSASHA256, 10 RSASHA512, 13 ECDSAP256SHA256, 14 ECDSAP384SHA384, 15 ED25519, 16 ED448). */
  algorithm?: 8 | 10 | 13 | 14 | 15 | 16;
  created_at: string;
  /** Data of the DNSKEY record, for the registrars that ask for it instead of the DS. */
  dnskey: string;
  id: string;
  /** Key size in bits (e.g. 256, 384, 456, 2048, 3072, 4096). */
  key_bits?: number;
  key_tag: number;
  private_status?: DnssecPrivateStatus;
  /** `incoming` and `outgoing` are the new key and the old one during a change. `spare` is a key that is not wanted, and whose DS was never confirmed, such as the one of a change that was cancelled: the server deletes it by itself. */
  state: "active" | "incoming" | "outgoing" | "spare";
}

/** Parameters for exporting a DNSSEC private key. */
export interface DnssecKeyExportRequest {
  /** Serialization format (default `pkcs8_encrypted_pem`). */
  format?: DnssecExportFormat;
  /** Encryption passphrase (minimum 12 bytes, required when `format` is `pkcs8_encrypted_pem`). */
  passphrase?: Sent | null;
}

/** Exported DNSSEC private key material. */
export interface DnssecKeyExportResponse {
  algorithm: 8 | 10 | 13 | 14 | 15 | 16;
  filename_base: string;
  format: DnssecExportFormat;
  id: string;
  key_bits: number;
  key_tag: number;
  private_key: Untrusted;
  /** Populated with the BIND `.key` DNSKEY line when `format` is `bind_private`; `null` otherwise. */
  public_key: Untrusted | null;
  zone: Untrusted;
}

/** Request to import an existing DNSSEC private key in PEM or BIND v1.3 format. */
export interface DnssecKeyImportRequest {
  /** Optional DNSSEC algorithm number (required as 8 or 10 for RSA PEM keys; inferred otherwise). */
  algorithm?: 8 | 10 | 13 | 14 | 15 | 16 | null;
  /** Authenticated denial of existence mode for `mode: import` (defaults to `nsec3`). */
  denial?: Denial;
  /** When true with `mode: import`, records the imported key's DS as already published at the registrar so the zone enters `active` directly. */
  ds_already_published?: boolean;
  /** `import` for initial zone migration, or `roll_import` to start a rollover with an imported incoming key. */
  mode?: "import" | "roll_import";
  /** Optional passphrase for decrypting PBES2 encrypted PKCS#8 PEM inputs. */
  passphrase?: Sent | null;
  /** Private key payload in PEM (PKCS#8, encrypted PKCS#8, SEC1, PKCS#1) or BIND v1.3 `.private` format. */
  private_key: Sent;
  /** Optional BIND `.key` record or DNSKEY RDATA to cross-check against the private key. */
  public_key?: Sent | null;
}

/** Public DNSSEC key entry in the global inventory (`GET /keys/dnssec`). */
export interface DnssecKeyInventoryItem {
  algorithm: 8 | 10 | 13 | 14 | 15 | 16;
  created_at: string;
  dnskey: string;
  ds_records: DsRecord[];
  ds_state: DnssecDsState;
  id: string;
  key_bits: number;
  key_tag: number;
  private_status: DnssecPrivateStatus;
  role: "active" | "incoming" | "outgoing" | "spare";
  zone: Untrusted;
}

export interface DnssecKeyInventoryPage {
  items: DnssecKeyInventoryItem[];
  next_cursor: string | null;
}

export interface DnssecKeysSummary {
  keys: number;
  lost_private: number;
  missing_private: number;
  zones: number;
}

export interface DnssecOptions {
  /** DNSSEC algorithm number for `enable` (default 13) or `roll-key` (default: current active key algorithm). Supported: 8 (RSASHA256), 10 (RSASHA512), 13 (ECDSAP256SHA256), 14 (ECDSAP384SHA384), 15 (ED25519), 16 (ED448). */
  algorithm?: 8 | 10 | 13 | 14 | 15 | 16;
  /** Without it, `enable` uses `nsec3`. */
  denial?: Denial;
  /** Without it, the server waits for 86400 seconds. */
  ds_ttl?: number;
  /** RSA key size in bits for algorithms 8 and 10 (default 2048). Must be 2048, 3072, or 4096. */
  key_bits?: 2048 | 3072 | 4096;
  /** Only for `confirm-ds` and `confirm-ds-removed`, by an administrator. Confirms that the private part of a key with a DS is permanently lost in every server, so the action proceeds instead of returning `secret_missing`. Use only after verifying that the DS has already been replaced or removed at the registrar, or validating resolvers will refuse the zone. */
  lost_private?: boolean;
}

/** Availability of a DNSSEC key's private part on this server. */
export type DnssecPrivateStatus = "present" | "missing" | "lost";

/** `unsigned`: no DNSSEC. `awaiting_ds`: signed, and the DS is not at the registrar yet. `active`: complete. `rolling`: the key is being changed. `disabling`: still signed, until the DS is gone. */
export type DnssecState = "unsigned" | "awaiting_ds" | "active" | "rolling" | "disabling";

/** Top-level Domain Tree root containing visible TLDs, zones, and Record Groups (F22). */
export interface DomainTree {
  record_groups: TreeRecordGroupNode[];
  tlds: TreeTldNode[];
  total_groups: number;
  total_zones: number;
}

export interface DsRecord {
  algorithm: number;
  digest: string;
  digest_type: number;
  key_tag: number;
  /** Data of the DS record, ready to copy. */
  record: string;
  /** `new` is the one that takes the place of `current` in a change of key. */
  use: "current" | "new";
}

export interface EditResult {
  /** The `id` of the batch, which is also the new version of each set that it changed. `null` in a dry run. */
  batch: string | null;
  changes: HistoryChange[];
  /** The `content_version` of the zone after the change or, in a dry run, now. */
  content_version: string;
  /** Only in a dry run, what would refuse the change (`invalid_zone`). Empty when it would be accepted. */
  problems: Finding[];
  /** What to look at, and does not refuse the change: in what was sent, such as a TXT without quotes that became several strings, and in the zone, also what was there before. */
  warnings: Finding[];
}

/** Something wrong, or something to look at. */
export interface Finding {
  detail: Untrusted;
  /** Field of the request that it is about, or `null`. */
  field: string | null;
  /** Position in the list of the request (`changes`, `names` or `zones`) or, in a restoration, in `changes` of the same answer. `null` when it is not about one item. */
  index: number | null;
  /** Name of the set that it is about, or `null`. */
  name: Untrusted | null;
  /** Type of the set that it is about, or `null`. */
  type: string | null;
}

/** Syntax mode of a `$GENERATE` rule (`range` for BIND syntax or `cidr` for IPv4/IPv6 CIDR blocks). */
export type GenerateMode = "range" | "cidr";

/** How explicit records on the same owner suppress `$GENERATE` synthesis (`rrtype` default, or `owner` for any explicit type). */
export type GenerateOverrideMode = "rrtype" | "owner";

/** Simulated response of the paired complementary zone/view when visible to the caller (D-0067). */
export interface GeneratePairedPreview {
  nodata: boolean;
  override_active: boolean;
  qname: Untrusted;
  rrsets: GeneratePreviewRRset[];
  source: GeneratePreviewSource;
  type?: string | null;
  view?: string | null;
  zone: Untrusted;
}

/** One explicit or synthesized RRset returned by `POST /zones/{zone}/generate/preview`. */
export interface GeneratePreviewRRset {
  name: Untrusted;
  records: Untrusted[];
  ttl: number;
  type: string;
}

/** Lookup simulation request for `POST /zones/{zone}/generate/preview` (F21). */
export interface GeneratePreviewRequest {
  /** Optional unsaved `$GENERATE` rule candidate evaluated transiently for live preview. */
  candidate?: GenerateRuleInput;
  /** Optional IPv4 or IPv6 address to resolve in a reverse or forward zone. */
  ip?: Sent | null;
  /** Query name (relative to the zone, `@`, or FQDN within the zone). */
  qname?: Sent | null;
  /** Optional RR type to test (defaults to `PTR` in reverse zones, `A`/`AAAA` for `ip` in forward zones, or `ANY`). */
  type?: string | null;
  view?: string | null;
}

/** Authoritative lookup precedence simulation and optional unsaved candidate preview (F21). */
export interface GeneratePreviewResult {
  candidate_paired_samples?: GenerateSampleRecord[];
  candidate_range_count?: number;
  candidate_range_exact?: boolean;
  candidate_samples?: GenerateSampleRecord[];
  candidate_warnings?: GenerateWarning[];
  inherited_pair: boolean;
  matched_rule_id?: string | null;
  nodata: boolean;
  override_active: boolean;
  paired_override_suppressed: boolean;
  paired_preview?: GeneratePairedPreview | null;
  qname?: Untrusted | null;
  rrsets: GeneratePreviewRRset[];
  source: GeneratePreviewSource;
  type?: string | null;
}

/** Winning lookup layer returned by `POST /zones/{zone}/generate/preview` (F21). */
export type GeneratePreviewSource = "explicit" | "generate" | "auto_ptr" | "wildcard" | "ent" | "nxdomain";

/** A dynamic `$GENERATE` rule (own or active inherited paired rule) on a zone or named view (F21). */
export interface GenerateRule {
  cidr?: string;
  comment?: Untrusted | null;
  /** Formatted BIND `$GENERATE` directive representation of the rule. */
  directive?: Untrusted;
  disabled: boolean;
  expand_in_xfr: boolean;
  id: string;
  inherited_pair: boolean;
  lhs?: Untrusted;
  linked_pair: boolean;
  linked_view?: string | null;
  linked_zone?: Untrusted | null;
  mode: GenerateMode;
  override_mode: GenerateOverrideMode;
  priority: number;
  range_count: number;
  range_exact: boolean;
  rhs?: Untrusted;
  separator?: Untrusted;
  /** Owning named view of an inherited paired rule, or `null` when default view, not inherited, or outside scope (D-0067). */
  source_view?: string | null;
  /** Owning zone of an inherited paired rule, or `null` when not inherited or outside the caller's read scope (D-0067). */
  source_zone?: Untrusted | null;
  start?: number;
  status: GenerateRuleStatus;
  step?: number;
  stop?: number;
  suppress_paired_override: boolean;
  template?: Untrusted;
  ttl: number;
  type: string;
  version?: string | null;
  view?: string | null;
  warning?: Untrusted | null;
  zone: Untrusted;
}

export interface GenerateRuleConflict extends Problem {
  /** The `$GENERATE` rule as it is now, or `null` when it was deleted. */
  current: GenerateRule | null;
}

/** Result of creating or dry-running a `$GENERATE` rule, including first 5 and last 5 synthesized samples on both sides. */
export interface GenerateRuleCreateResult {
  dry_run: boolean;
  paired_samples: GenerateSampleRecord[];
  rule: GenerateRule;
  samples: GenerateSampleRecord[];
  warnings: GenerateWarning[];
}

/** Structured or raw BIND `$GENERATE` rule input for creation, update, or preview candidate evaluation (F21). */
export interface GenerateRuleInput {
  cidr?: string;
  comment?: Sent | null;
  /** Raw BIND `$GENERATE` directive line (e.g. `$GENERATE 1-254 $ 3600 IN PTR host-$.clients.example.com.`). */
  directive?: Sent;
  disabled?: boolean;
  dry_run?: boolean;
  expand_in_xfr?: boolean;
  lhs?: Sent;
  linked_pair?: boolean;
  linked_view?: string | null;
  linked_zone?: Sent | null;
  mode?: GenerateMode;
  override_mode?: GenerateOverrideMode;
  priority?: number;
  rhs?: Sent;
  separator?: Sent;
  start?: number;
  step?: number;
  stop?: number;
  suppress_paired_override?: boolean;
  template?: Sent;
  ttl?: number;
  type?: string;
  view?: string | null;
}

/** List of own and inherited paired `$GENERATE` rules and operational warnings for a zone or view. */
export interface GenerateRuleList {
  items: GenerateRule[];
  warnings: GenerateWarning[];
}

/** Operational status of a `$GENERATE` rule (`active`, `disabled`, or `suspended`). */
export type GenerateRuleStatus = "active" | "disabled" | "suspended";

export interface GenerateRuleWriteConflictProblem extends Problem {
  /** Validation or limit details; present with `limit_reached`. */
  errors?: Finding[];
}

/** Whether a sample comes from the beginning (`first`) or end (`last`) of the synthesized range. */
export type GenerateSamplePosition = "first" | "last";

/** One synthesized sample record from the first or last items of a `$GENERATE` rule. */
export interface GenerateSampleRecord {
  name: Untrusted;
  position: GenerateSamplePosition;
  records: Untrusted[];
  ttl: number;
  type: string;
}

/** Operational warning for dynamic `$GENERATE` or `Auto-PTR` synthesis on a zone or named view (F21). */
export interface GenerateWarning {
  code: GenerateWarningCode;
  message: Untrusted;
  rule_id?: string | null;
}

/** Stable operational warning code for dynamic `$GENERATE` or `Auto-PTR` synthesis (F21). */
export type GenerateWarningCode = "generate_dnssec_rsa" | "generate_dnssec_nsec3_white_lies" | "generate_xfr_not_expanded" | "generate_xfr_expand_limit" | "generate_paired_target_unavailable" | "generate_rule_invalid";

/** Cryptographically generated 32-byte operational secret returned once. */
export interface GeneratedSecretResponse {
  base64: Untrusted;
  hex: Untrusted;
  length_bytes: number;
}

/** State of the local GeoIP MMDB database on this server. */
export interface GeoipStatus {
  /** Whether `geoip.file` is configured on this server. */
  configured: boolean;
  /** Whether a valid GeoIP database is currently loaded in memory. */
  loaded: boolean;
  /** When the loaded database was last loaded or reloaded, or `null` when none is loaded. */
  updated_at: string | null;
}

export interface GroupAttachConflictProblem extends Problem {
  /** Field details; present with `duplicate_record_group`. */
  errors?: Finding[];
}

export interface GroupAttachRequest {
  /** Optional 0-based insertion index (0..31); omit or pass null to append at the end. */
  position?: number | null;
  targets: GroupTargetInput[];
}

export interface GroupBatchConflict extends Problem {
  conflicts: GroupConflictItem[];
}

export interface GroupBatchRequest {
  changes: (GroupPutChange | GroupDeleteChange)[];
}

/** Non-fatal warning emitted while composing Record Group or template layers onto a zone or named view (specs/021 §3). */
export interface GroupCompositionWarning {
  code: "shadowed_by_cname" | "cname_conflict_suppressed" | "group_record_invalid" | "group_weights_conflict";
  message: Untrusted;
  owner: Untrusted;
  source_group: Untrusted;
  type: string;
}

export interface GroupConflictItem {
  current: GroupRRset | null;
  index: number;
  name: Untrusted;
  type: string;
}

export interface GroupCreateConflictProblem extends Problem {
  /** What is wrong, item by item; present with `name_in_use` or `limit_reached`. */
  errors?: Finding[];
}

export interface GroupDeleteChange {
  name: Sent;
  op: "delete";
  type: string;
  version: string;
}

export interface GroupDetachRequest {
  /** When true, copies effective records supplied by this group into direct RRsets of each target in the same atomic batch. */
  materialize?: boolean;
  targets: GroupTargetInput[];
}

export interface GroupEditResult {
  batch: string | null;
  changes: GroupHistoryChange[];
  content_version: string;
  /** Detailed impact on linked zones and named views visible to the caller (D-0067). */
  impacted_zones: GroupZoneImpact[];
  /** Total number of linked zones and named views impacted by this change. */
  impacted_zones_count: number;
  problems: Finding[];
  warnings: Finding[];
}

export interface GroupHistoryBatch {
  author: Untrusted;
  changes: GroupHistoryChange[];
  id: string;
  origin: Origin;
  server: Untrusted;
  time: string;
}

export interface GroupHistoryChange {
  action: "created" | "changed" | "deleted";
  after: RRsetValue | null;
  applied: boolean;
  before: RRsetValue | null;
  item: "record_group" | "group_rrset";
  name: Untrusted | null;
  type: string | null;
}

export interface GroupHistoryPage {
  items: GroupHistoryBatch[];
  next_cursor: string | null;
}

export interface GroupInUseProblem extends Problem {
  /** Total number of zones and named views still attached to this Record Group (only with `group_in_use`). */
  zone_count?: number;
  /** Linked zones and named views visible to the caller (only with `group_in_use`). */
  zones?: GroupInUseZoneRef[];
}

/** A zone or named view currently linked to a Record Group and visible to the caller. */
export interface GroupInUseZoneRef {
  view: string | null;
  zone: Untrusted;
}

export interface GroupLinkResult {
  batch: string;
  group: string;
  materialized?: boolean;
  targets: GroupTargetOutcome[];
}

/** Explicit Record Group role assigned to an account (F19, specs/022). */
export interface GroupPermission {
  group: string;
  role: GroupRole;
  version: string;
}

export interface GroupPermissionConflict extends Problem {
  /** The Record Group permission as it is now, or `null` when it does not exist. */
  current: GroupPermission | null;
}

export interface GroupPermissionInput {
  role: GroupRole;
}

export interface GroupPermissionPage {
  items: GroupPermission[];
  next_cursor: string | null;
}

export interface GroupPutChange {
  auto_hints?: boolean;
  comment?: Sent | null;
  disabled?: boolean;
  expires_at?: string | null;
  merge?: boolean;
  name: Sent;
  op: "put";
  records: Sent[];
  ttl?: number;
  type: string;
  version: string | null;
  weights?: number[] | null;
}

/** One relative RRset stored inside a Record Group (F18, specs/021). */
export interface GroupRRset {
  active: boolean;
  auto_hints?: boolean;
  comment?: Untrusted;
  /** When true, omitted from zone composition without deleting the set. */
  disabled: boolean;
  editable: boolean;
  expires_at?: string | null;
  inactive_reason: "superseded" | "not_accepted" | null;
  /** When true on multi-value types, combines and deduplicates records with higher-precedence layers. */
  merge: boolean;
  name: Untrusted;
  records: Untrusted[];
  superseded_by: string[];
  supersedes: string[];
  ttl: number;
  type: string;
  updated_at: string;
  updated_by: Untrusted | null;
  version: string;
  weights?: number[];
}

export interface GroupRRsetConflict extends Problem {
  current: GroupRRset | null;
}

export interface GroupRRsetPage {
  items: GroupRRset[];
  next_cursor: string | null;
  /** Current 1-based page number (present in numbered and `all` pagination modes). */
  page?: number;
  /** Requested page size, or returned item count in `all` mode. */
  per_page?: number;
  /** Exact total number of matching Record Group RRsets. */
  total_count?: number;
  /** Total number of pages for the current `per_page` (`0` when `total_count` is `0`, `1` in `all` mode when non-empty). */
  total_pages?: number;
  /** True when `limit=all` or `per_page=all` was capped by the server `api.max_all_items` ceiling. */
  truncated?: boolean;
}

export interface GroupRRsetPutRequest {
  auto_hints?: boolean;
  comment?: Sent | null;
  disabled?: boolean;
  expires_at?: string | null;
  /** Combine and deduplicate with higher-precedence layers (multi-value types only). */
  merge?: boolean;
  records: Sent[];
  ttl?: number;
  weights?: number[] | null;
}

export type GroupRole = "viewer" | "editor" | "group_admin";

/** Non-sensitive status of `sync.group_secret` and rotation progress across peers. */
export interface GroupSecretStatus {
  configured: boolean;
  has_previous: boolean;
  peers_current: number;
  peers_previous: number;
  source: SecretSource;
  writable: boolean;
}

export interface GroupTargetInput {
  /** Optional named view identifier; omit or pass null for the zone default view. */
  view?: string | null;
  zone: Sent;
}

export interface GroupTargetOutcome {
  record_groups: string[];
  view: string | null;
  zone: Untrusted;
}

/** Lazy expansion of a Record Group with its records and caller-visible linked zones (F22). */
export interface GroupTree {
  group: RecordGroup;
  linked_zones: GroupZoneLink[];
  next_cursor: string | null;
  records: GroupTreeRecord[];
  total_records: number;
}

/** Summary of one RRset inside an expanded Record Group tree node. */
export interface GroupTreeRecord {
  active: boolean;
  disabled: boolean;
  merge: boolean;
  name: Untrusted;
  records: Untrusted[];
  ttl: number;
  type: string;
}

/** Impact summary on one linked zone or named view visible to the caller. */
export interface GroupZoneImpact {
  problems: Finding[];
  view: string | null;
  warnings: GroupCompositionWarning[];
  zone: Untrusted;
}

/** Attachment of a Record Group to a zone or named view with its 0-based precedence position. */
export interface GroupZoneLink {
  position: number;
  view: string | null;
  zone: Untrusted;
}

export interface GroupZonePage {
  items: GroupZoneLink[];
  next_cursor: string | null;
}

export interface HistoryChange {
  action: "created" | "changed" | "deleted";
  after: RRsetValue | null;
  /** False when the change lost to one made at the same time in another server. It can be restored. */
  applied: boolean;
  before: RRsetValue | null;
  /** What changed. Only a set of records (`rrset`) has name, type and values. */
  item: "rrset" | "zone" | "dnssec";
  name: Untrusted | null;
  type: string | null;
}

/** Non-sensitive server policy flags governing private key downloads, encryption, RSA-16384 generation, and automatic zone certificates (F23). */
export interface KeyPolicyPublic {
  allow_rsa_16384_generate: boolean;
  require_encrypted_export: boolean;
  require_reauth_for_download: boolean;
  zone_certificates_default_enabled: boolean;
  zone_certificates_enabled: boolean;
}

/** Unified summary of visible private keys across DNSSEC, TSIG, TLS, and local system categories. */
export interface KeysSummary {
  dnssec: DnssecKeysSummary;
  /** Summary of visible managed asymmetric/PQC keys (F23). */
  managed_keys?: ManagedKeysSummary;
  /** Non-sensitive server key and zone certificate policy flags (F23). */
  policy?: KeyPolicyPublic;
  system: SystemKeysBrief | null;
  tls: TlsKeySummary | null;
  tsig: TsigKeysSummary;
  /** Summary of visible zone and record certificates (F23). */
  zone_certificates?: ZoneCertificatesSummary;
}

/** Public metadata of a versioned managed asymmetric/PQC key (never includes private material). */
export interface ManagedKey {
  algorithm: Untrusted;
  bindings: Untrusted[];
  created_at?: string | null;
  current_version: number;
  description?: Untrusted;
  global: boolean;
  key_bits: number;
  key_id: string;
  last_rotated_at?: string | null;
  last_rotation_reason?: Untrusted | null;
  owner_record?: Untrusted | null;
  public_key_pem?: Untrusted | null;
  public_key_sha256?: Untrusted | null;
  rotate_on_renew: boolean;
  updated_at?: string | null;
  usage: Untrusted;
  version?: string;
  zone?: Untrusted | null;
}

export interface ManagedKeyConflictProblem extends Problem {
  errors?: Finding[];
}

export interface ManagedKeyCsrRequest {
  common_name?: Sent | null;
  email_addresses?: Sent[] | null;
  sans?: Sent[] | null;
  version?: number | null;
}

export interface ManagedKeyCsrResponse {
  algorithm: Untrusted;
  csr_pem: Untrusted;
  key_id: string;
  version: number;
  zone?: Untrusted | null;
}

/** Detailed view of a managed key including all retained versions. */
export interface ManagedKeyDetail extends ManagedKey {
  versions: ManagedKeyVersion[];
}

export type ManagedKeyExportFormat = "pkcs8_pem" | "pkcs8_encrypted_pem";

export interface ManagedKeyExportRequest {
  format?: ManagedKeyExportFormat;
  passphrase?: Sent | null;
  pqc_format?: PqcKeyFormat;
}

export interface ManagedKeyPage {
  items: ManagedKey[];
  next_cursor: string | null;
  page?: number;
  per_page?: number;
  total_count?: number;
  total_pages?: number;
  truncated?: boolean;
}

export interface ManagedKeyPrivateResponse {
  algorithm: Untrusted;
  format: ManagedKeyExportFormat;
  key_id: string;
  pqc_format?: Untrusted | null;
  private_key_pem: Untrusted;
  private_key_sha256: string;
  public_key_pem: Untrusted;
  public_key_sha256: string;
  version: number;
  zone?: Untrusted | null;
}

/** Public metadata of one numbered version of a managed key. */
export interface ManagedKeyVersion {
  activated_at?: string | null;
  algorithm: Untrusted;
  compromised_at?: string | null;
  created_at?: string | null;
  imported: boolean;
  key_bits: number;
  key_id: string;
  private_key_sha256: string;
  private_missing: boolean;
  public_key_pem: Untrusted;
  public_key_sha256: string;
  replaced_at?: string | null;
  rotation_reason?: Untrusted | null;
  status: ManagedKeyVersionStatus;
  version: number;
}

export interface ManagedKeyVersionConflict extends Problem {
  current: ManagedKey | null;
}

export interface ManagedKeyVersionPage {
  items: ManagedKeyVersion[];
  next_cursor: string | null;
  page?: number;
  per_page?: number;
  total_count?: number;
  total_pages?: number;
  truncated?: boolean;
}

export type ManagedKeyVersionStatus = "staged" | "active" | "retired" | "compromised";

/** Summary counts of visible managed asymmetric/PQC keys for GET /keys (F23). */
export interface ManagedKeysSummary {
  global: number;
  post_quantum: number;
  total: number;
  zone: number;
}

/** Request to atomically rotate the local `master.key` and re-encrypt all stored secrets. */
export interface MasterKeyRotateRequest {
  /** Must be `true` to confirm master key rotation. */
  confirm: boolean;
  /** Proceed even when no recent backup (within 24 hours) is found. */
  force?: boolean;
  /** Optional replacement 32-byte master key as 64 hexadecimal digits; omit or pass `null` to generate one randomly. */
  new_key?: Sent | null;
}

/** Non-sensitive metadata of the newly activated `master.key`. */
export interface MasterKeyRotateResponse {
  encrypted_secrets: number;
  fingerprint: string;
  rotated_at: string;
}

/** Non-sensitive metadata for the local database master key. */
export interface MasterKeyStatus {
  encrypted_secrets: number;
  fingerprint: string;
  last_backup_at: string | null;
  recent_backup: boolean;
  rotated_at: string;
}

/** Summary of a Tenant membership of the current account (F19). */
export interface MeTenant {
  name: Untrusted;
  role: TenantRole;
  slug: string;
}

/** Provenance of a record in Domain Tree and global search responses. */
export type NavigationOrigin = "direct" | "group" | "generate" | "template";

export interface NewBatch {
  /** At most one change for each set. Together, with the values before them, they have up to 1 MB. */
  changes: (PutChange | DeleteChange)[];
}

export interface NewCatalogMember {
  coo?: Sent | null;
  group?: Sent;
  unique_id?: Sent;
  zone: Sent;
}

export interface NewTenant {
  allowed_zone_suffixes?: Sent[] | null;
  description?: Sent;
  name: Sent;
  quotas?: TenantQuotasInput;
  slug: string;
}

export interface NewToken {
  acme_name: Sent | null;
  acme_only: boolean;
  /** Grant access to all Record Groups visible to the account (F19). */
  all_record_groups?: boolean;
  /** Optional opt-in capability subset granted to the token (F19). */
  capabilities?: CapabilityName[] | null;
  /** Optional allowlist of certificate IDs or FQDNs (for example `default`, `mail.example.com`) accessible to this token (F23, D-0074). */
  certificates?: string[] | null;
  /** Explicit opt-in capability allowing download of zone/record certificate private keys (default false; F23, D-0074). */
  download_zone_certificates?: boolean;
  /** In the future, or `null` for no end. */
  expires_at: string | null;
  /** Explicit opt-in capability allowing private key export on API and MCP (default false; F20, D-0071). */
  export_private_keys?: boolean;
  /** Explicit opt-in capability allowing key lifecycle operations on API and MCP (default false; F20, D-0071). */
  manage_keys?: boolean;
  /** Unique among the tokens of the account. */
  name: Sent;
  /** Optional explicit list of Record Group names accessible to the token (F19). */
  record_groups?: string[] | null;
  /** At most the one of the account in each zone of the list. `acme_only` takes `editor`. */
  role: Role;
  /** Optional granular record rules restricting operations by domain pattern and record types (F11, mutually exclusive with `acme_only`). */
  rules?: UpdateRuleInput[] | null;
  /** Optional per-zone view restrictions (`@default` or named views; F19). */
  views?: TokenZoneViewsInput[] | null;
  /** `null` for every zone of the account, or a list of zones (may be empty when `record_groups` or `all_record_groups` is set). A zone that the account does not see is refused with the same error as one that does not exist. */
  zones: Sent[] | null;
}

export interface NewTsigKey {
  acme_name: Sent | null;
  acme_only: boolean;
  algorithm?: TsigAlgorithm;
  /** Optional BIND `key "<name>" { algorithm <alg>; secret "<b64>"; };` stanza to import. Mutually exclusive with `secret`. */
  bind_conf?: Sent | null;
  /** In the future, or `null` for no end. */
  expires_at: string | null;
  name?: string;
  /** Optional granular DNS UPDATE rules restricting operations by domain pattern and record types (F11, mutually exclusive with `acme_only`). */
  rules?: UpdateRuleInput[] | null;
  /** Optional Base64 secret to import instead of generating one (RFC 8945 §8: >= 32 B for hmac-sha256, >= 64 B for hmac-sha512). Mutually exclusive with `bind_conf`. */
  secret?: Sent | null;
}

export interface NewUser {
  administrator: boolean;
  email: Sent | null;
  password: Sent;
  username: Sent;
}

export interface NewView {
  /** ISO 3166-1 alpha-2 country codes matched via the local GeoIP database. At least one network or country is required. */
  countries?: string[];
  name: string;
  /** CIDR prefixes matched against the client IP. At least one network or country is required. */
  networks?: string[];
  priority: number;
  /** Mark this view as private/internal so it never evaluates EDNS Client Subnet (default false). */
  private?: boolean;
  /** Ordered list of Record Group names attached specifically to this named view (up to 32; F18). */
  record_groups?: string[] | null;
}

export interface NewZones {
  /** Override `zone_certificates.default_enabled` when creating active direct primary zones (F23). */
  auto_certificate?: boolean;
  /** Mailbox of the SOA record, as a name: `first.last@example.net` is `first\.last.example.net.`. An address with `@` is refused. Required for primary zones. */
  contact?: Sent;
  kind?: ZoneKind;
  names: Sent[];
  /** Targets of the NS records. The first one is also the primary server of the SOA record. Required for primary zones. */
  nameservers?: Sent[];
  /** Optional Tenant slug to assign the new zones to (F19). Required when called by a `tenant_admin`. */
  tenant_id?: string | null;
  transfer?: ZoneTransferConfigInput | null;
}

export interface NotifyACLRule {
  cidrs?: string[];
  tsig_key_names?: Untrusted[];
}

export interface NotifyACLRuleInput {
  cidrs?: string[];
  tsig_key_names?: Sent[];
}

export interface NotifyResult {
  error?: Untrusted;
  notify_failed: number;
  sent: number;
  zone: Untrusted;
}

export interface NotifyTarget {
  address: Untrusted;
  port?: number;
  transport?: "udp" | "tcp" | "dot" | "doq";
  tsig_key_name?: Untrusted;
}

export interface NotifyTargetInput {
  address: Sent;
  port?: number;
  transport?: "udp" | "tcp" | "dot" | "doq";
  tsig_key_name?: Sent;
}

/** Where a change came from. `web` is a session, `api` a token, and `server` what a server did by itself, or in a way that this version does not know. */
export type Origin = "web" | "api" | "mcp" | "dns_update" | "cli" | "server";

export interface PasswordChange {
  current_password: Sent;
  new_password: Sent;
}

/** Public metadata and PEM of a server-generated pending CSR. */
export interface PendingCsr {
  common_name: Untrusted;
  created_at: string;
  csr_pem: Untrusted;
  key_algorithm: string;
  key_bits: number;
  sans: Untrusted[];
}

export interface Permission {
  /** Effective capability flags stored on this zone permission (F19). */
  capabilities?: ZoneCapabilities;
  /** Optional per-account record pattern restrictions for this zone (F19). */
  record_rules?: UpdateRule[];
  role: ZoneRole;
  version: string;
  /** Per-view roles when `views_mode` is `explicit` (`@default` and named views; F19). */
  views?: ViewPermission[];
  views_mode?: ViewsMode;
  zone: Untrusted;
}

export interface PermissionConflict extends Problem {
  /** The permission as it is now, or `null` when it does not exist. */
  current: Permission | null;
}

export interface PermissionInput {
  /** Optional custom capability flags (only for `editor` or `zone_admin`; omitted uses role defaults; F19). */
  capabilities?: ZoneCapabilitiesInput | null;
  /** Optional per-account record pattern restrictions for this zone (F19). */
  record_rules?: UpdateRuleInput[] | null;
  role: ZoneRole;
  /** Per-view roles when `views_mode` is `explicit` (`@default` and named views; F19). */
  views?: ViewPermissionInput[] | null;
  views_mode?: ViewsMode;
}

export interface PermissionPage {
  items: Permission[];
  next_cursor: string | null;
}

export type PqcKeyFormat = "seed" | "expanded" | "both";

export interface PrimaryEndpoint {
  address: Untrusted;
  cert_sha256?: Untrusted;
  port?: number;
  sni?: Untrusted;
  transport?: "tcp" | "dot" | "doq";
  tsig_key_name?: Untrusted;
}

export interface PrimaryEndpointInput {
  address: Sent;
  cert_sha256?: Sent;
  port?: number;
  sni?: Sent;
  transport?: "tcp" | "dot" | "doq";
  tsig_key_name?: Sent;
}

/** Error, as in RFC 9457. */
export interface Problem {
  code: ProblemCode;
  detail: Untrusted;
  status: number;
  /** The name of the status, always the same one. */
  title: Untrusted;
  type: "about:blank";
}

/** Stable code for programs. x-problem-codes has the meaning of each one. */
export type ProblemCode = "malformed_request" | "invalid_cursor" | "authentication_required" | "invalid_token" | "invalid_credentials" | "wrong_account" | "forbidden" | "credential_not_accepted" | "password_change_required" | "forged_request" | "insecure_connection" | "view_access_denied" | "zone_suffix_forbidden" | "reauth_required" | "not_found" | "route_not_found" | "method_not_allowed" | "zone_exists" | "user_exists" | "name_in_use" | "limit_reached" | "last_administrator" | "own_server" | "dnssec_wrong_state" | "dnssec_waiting" | "not_enough_memory" | "secret_missing" | "log_unavailable" | "zone_read_only" | "group_in_use" | "duplicate_record_group" | "quota_exceeded" | "tenant_in_use" | "key_tag_collision" | "read_only_secret_source" | "tls_not_configured" | "acme_not_configured" | "no_pending_csr" | "zone_certificate_ineligible" | "zone_certificate_disabled" | "key_in_use" | "caa_blocked" | "delegation_not_ready" | "cluster_quorum_not_met" | "acme_operation_not_supported" | "version_conflict" | "body_too_large" | "unsupported_media_type" | "invalid_request" | "invalid_zone" | "group_apex_ns_forbidden" | "group_merge_singleton" | "too_many_record_groups" | "invalid_regex" | "version_required" | "rate_limited" | "too_many_attempts" | "internal_error" | "result_unknown" | "not_ready" | "overloaded" | "storage_unavailable" | "storage_full" | "writes_stopped";

export interface ProblemWithErrors extends Problem {
  /** What is wrong, item by item and field by field; the first 1000. */
  errors: Finding[];
}

export interface PutChange {
  /** Request or disable a dedicated TLS certificate for this record owner in `@default` (F23). */
  auto_certificate?: boolean;
  /** Automatically maintain ipv4hint/ipv6hint on SVCB/HTTPS records (F10). */
  auto_hints?: boolean;
  /** Optional extra DNS SANs within the zone for this record's dedicated certificate, or null to clear (F23). */
  certificate_extra_sans?: Sent[] | null;
  /** Optional managed key ID to bind to this record's dedicated certificate, or null/empty to clear (F23). */
  certificate_key_id?: Sent | null;
  /** Optional ACME profile name for this record's dedicated certificate, or null/empty to clear (F23). */
  certificate_profile?: Sent | null;
  /** Optional operator comment (empty string or null clears it; F10). */
  comment?: Sent | null;
  /** Administratively disable this record set (F10). */
  disabled?: boolean;
  /** Optional UTC instant for automatic removal, or null to clear (F10). */
  expires_at?: string | null;
  name: Sent;
  op: "put";
  /** Block lower-precedence Record Group RRsets for this (owner, type), even when merge=true (F18). */
  override_groups?: boolean;
  records: Sent[];
  /** Synchronize PTR records in hosted reverse zones for A/AAAA records (F10). */
  sync_ptr?: boolean;
  ttl?: number;
  type: string;
  /** The version that was read, or `null` to create the set. */
  version: string | null;
  /** Positive per-record weights for Weighted Round Robin on A or AAAA records, or null/empty to clear (F11). */
  weights?: number[] | null;
}

export interface QueryEntry {
  client: string;
  /** Microseconds to answer. */
  duration_us: number;
  /** Privacy-truncated EDNS Client Subnet prefix (max /24 IPv4 or /56 IPv6) when ECS is enabled on the zone, or `null`. */
  ecs: string | null;
  name: Untrusted;
  port: number;
  rcode: string;
  server: Untrusted;
  /** Bytes of the answer. */
  size: number;
  time: string;
  transport: "udp" | "tcp" | "dot" | "doh" | "doh-h3" | "doq";
  type: string;
  /** The view that answered, or `null` for the default one. */
  view: string | null;
  /** The zone that answered, or `null` when the name is of none. */
  zone: Untrusted | null;
}

export interface QueryPage {
  items: QueryEntry[];
  next_cursor: string | null;
}

/** The records with the same name and type. */
export interface RRset {
  /** Whether the set is in the answers. */
  active: boolean;
  /** Whether a dedicated TLS certificate is requested for this record owner in `@default` (F23). */
  auto_certificate?: boolean;
  /** Whether ipv4hint/ipv6hint parameters are automatically synchronized for SVCB/HTTPS records (F10). */
  auto_hints?: boolean;
  /** Optional extra DNS SANs within the zone for this record's dedicated certificate (F23). */
  certificate_extra_sans?: Untrusted[];
  /** Optional managed key ID bound to this record's dedicated certificate (F23). */
  certificate_key_id?: string;
  /** Optional ACME profile name for this record's dedicated certificate (F23). */
  certificate_profile?: string;
  /** Optional operator comment attached to this record set (F10). */
  comment?: Untrusted;
  /** Whether this set is administratively disabled from DNS answers, DNSSEC signing, and AXFR (F10). */
  disabled?: boolean;
  /** Whether the API changes sets of this type. One that is not can still be deleted, unless the server makes it. */
  editable: boolean;
  /** Optional UTC instant after which this record set is automatically removed (F10). */
  expires_at?: string | null;
  /** `superseded`: a CNAME and other types were created at this name in different servers, and the newest stays. `not_accepted`: it came from a server of another version, and this one does not know how to use it. */
  inactive_reason: "superseded" | "not_accepted" | null;
  /** Whether this inherited group record set has merge enabled (F18). */
  merge?: boolean;
  /** Record Group names whose merge=true RRsets were combined into this effective record set (F18). */
  merged_from?: string[];
  name: Untrusted;
  /** Provenance of this record set when include_inherited=true (`direct`, `group`, or `template`; F18). */
  origin?: "direct" | "group" | "template";
  /** Whether this inherited record set is shadowed by a higher-precedence definition (F18). */
  overridden?: boolean;
  /** Whether this direct record set blocks lower-precedence group RRsets even when merge=true (F18). */
  override_groups?: boolean;
  records: Untrusted[];
  /** Record Group name that supplied this inherited record set (F18). */
  source_group?: string;
  /** Types of the sets of the same name that took the place of this one. */
  superseded_by: string[];
  /** Types of the sets of the same name that become active again if this one is deleted. */
  supersedes: string[];
  ttl: number;
  type: string;
  updated_at: string;
  /** Who made the last change, or `null` when it is no longer in the history. */
  updated_by: Untrusted | null;
  version: string;
  /** Positive selection weights for Weighted Round Robin on A or AAAA records (F11). */
  weights?: number[];
}

export interface RRsetConflict extends Problem {
  /** The set as it is now, or `null` when it does not exist. */
  current: RRset | null;
}

export interface RRsetInput {
  /** Request or disable a dedicated TLS certificate for this record owner in `@default` (F23). */
  auto_certificate?: boolean;
  /** Automatically maintain ipv4hint/ipv6hint on SVCB/HTTPS records (F10). */
  auto_hints?: boolean;
  /** Optional extra DNS SANs within the zone for this record's dedicated certificate, or null to clear (F23). */
  certificate_extra_sans?: Sent[] | null;
  /** Optional managed key ID to bind to this record's dedicated certificate, or null/empty to clear (F23). */
  certificate_key_id?: Sent | null;
  /** Optional ACME profile name for this record's dedicated certificate, or null/empty to clear (F23). */
  certificate_profile?: Sent | null;
  /** Optional operator comment (empty string or null clears it; F10). */
  comment?: Sent | null;
  /** Administratively disable this record set from DNS answers, DNSSEC, and AXFR (F10). */
  disabled?: boolean;
  /** Optional UTC instant for automatic removal, or null to clear (F10). */
  expires_at?: string | null;
  /** Block lower-precedence Record Group RRsets for this (owner, type), even when merge=true (F18). */
  override_groups?: boolean;
  records: Sent[];
  /** Synchronize PTR records in hosted reverse zones for A/AAAA records (F10). */
  sync_ptr?: boolean;
  ttl?: number;
  /** Positive per-record weights for Weighted Round Robin on A or AAAA records, or null/empty to clear (F11). */
  weights?: number[] | null;
}

export interface RRsetPage {
  items: RRset[];
  next_cursor: string | null;
  /** Current 1-based page number (present in numbered and `all` pagination modes). */
  page?: number;
  /** Requested page size, or returned item count in `all` mode. */
  per_page?: number;
  /** Exact total number of matching record sets within the caller's visible scope. */
  total_count?: number;
  /** Total number of pages for the current `per_page` (`0` when `total_count` is `0`, `1` in `all` mode when non-empty). */
  total_pages?: number;
  /** True when `limit=all` or `per_page=all` was capped by the server `api.max_all_items` ceiling. */
  truncated?: boolean;
}

export interface RRsetValue {
  records: Untrusted[];
  ttl: number;
}

/** Current password to confirm an active web session for sensitive key operations. */
export interface ReauthenticateRequest {
  password: Sent;
}

/** Expiration timestamp of the recent password confirmation window. */
export interface ReauthenticateResponse {
  reauthenticated_until: string;
}

/** A reusable Record Group synchronized across the server cluster (F18, specs/021). */
export interface RecordGroup {
  /** Whether NS records at `@` are permitted inside this group. */
  allow_apex_ns: boolean;
  /** Version of the newest change to this group or its RRsets; sent in `If-Match` on restore. */
  content_version: string;
  created_at: string;
  description: Untrusted;
  /** When true, the group stops supplying records to linked zones without losing attachments. */
  disabled: boolean;
  inactive_rrset_count: number;
  name: string;
  /** Effective role of the caller on this Record Group (F19). */
  role?: GroupRole;
  rrset_count: number;
  /** Optional Tenant slug owning this Record Group, or `null` for global groups (F19). */
  tenant_id?: string | null;
  updated_at: string;
  /** Version of the Record Group metadata; sent in `If-Match` on metadata update and delete. */
  version: string;
  /** Total number of zones and named views currently linked to this group. */
  zone_count: number;
}

export interface RecordGroupConflict extends Problem {
  current: RecordGroup;
}

export interface RecordGroupCreateRequest {
  allow_apex_ns?: boolean;
  description?: Sent;
  disabled?: boolean;
  name: string;
  /** Optional Tenant slug to assign the new Record Group to (F19). Required when called by a `tenant_admin`. */
  tenant_id?: string | null;
}

export interface RecordGroupPage {
  items: RecordGroup[];
  next_cursor: string | null;
  /** Current 1-based page number (present in numbered and `all` pagination modes). */
  page?: number;
  /** Requested page size, or returned item count in `all` mode. */
  per_page?: number;
  /** Exact total number of matching Record Groups within the caller's visible scope. */
  total_count?: number;
  /** Total number of pages for the current `per_page` (`0` when `total_count` is `0`, `1` in `all` mode when non-empty). */
  total_pages?: number;
  /** True when `limit=all` or `per_page=all` was capped by the server `api.max_all_items` ceiling. */
  truncated?: boolean;
}

export interface RecordGroupUpdateRequest {
  allow_apex_ns?: boolean;
  description?: Sent;
  disabled?: boolean;
  /** Optional Tenant slug assignment (Global Administrator only; empty string or null clears; F19). */
  tenant_id?: Sent | null;
}

/** All the sets that a batch changed. */
export interface RestoreBatch {
  batch: string;
  scope: "batch";
  value?: RestoreValue;
}

/** All the sets of the zone, as they were right after a batch. */
export interface RestoreInstant {
  batch: string;
  scope: "instant";
}

/** One set of a batch. */
export interface RestoreRRset {
  batch: string;
  name: Sent;
  scope: "rrset";
  type: string;
  value?: RestoreValue;
}

export type RestoreTarget = RestoreRRset | RestoreBatch | RestoreInstant;

/** The value from before the batch, or the one that the batch wrote, for what lost to another change. */
export type RestoreValue = "before" | "after";

export type RevocationReason = "unspecified" | "keyCompromise" | "affiliationChanged" | "superseded" | "cessationOfOperation";

export interface RevokeZoneCertRequest {
  reason?: RevocationReason;
  reissue?: boolean;
}

export type Role = "administrator" | "zone_admin" | "editor" | "viewer";

export interface RollZoneAcmeAccountKeyRequest {
  algorithm?: Sent | null;
}

export interface RollZoneAcmeAccountKeyResponse {
  account: ZoneCertAcmeAccountInfo;
  profile: string;
  thumbprint: Untrusted;
}

export interface RotateManagedKeyRequest {
  algorithm?: Sent | null;
  mark_previous_compromised?: boolean;
  passphrase?: Sent | null;
  private_key_pem?: Sent | null;
  reason?: Sent | null;
}

/** Updated TSIG key metadata along with its newly rotated Base64 secret. */
export interface RotatedTsigKey {
  /** The new secret in Base64, shown only now. */
  secret: Untrusted;
  tsig_key: TsigKey;
}

/** Matching mode for global cross-zone record search (F22). */
export type SearchMatchMode = "auto" | "exact" | "substring" | "wildcard" | "regex";

/** One record matching a global cross-zone search query (F22). */
export interface SearchRecordMatch {
  active: boolean;
  disabled: boolean;
  exact_match?: boolean;
  fqdn: Untrusted | null;
  generate_rule_id: string | null;
  inherited_pair?: boolean;
  kind: SearchResultKind;
  matched_on?: "name" | "value" | "both";
  merged_from?: string[];
  name: Untrusted;
  origin: NavigationOrigin;
  overridden: boolean;
  records: Untrusted[];
  source_group: string | null;
  ttl: number;
  type: string;
  view: string | null;
  zone: Untrusted | null;
}

/** Paginated global cross-zone record search response (F22). */
export interface SearchRecordsPage {
  effective_match_mode: SearchMatchMode;
  items: SearchRecordMatch[];
  next_cursor: string | null;
  page?: number;
  per_page?: number;
  total_count: number;
  total_pages?: number;
  truncated: boolean;
}

/** Whether a search result belongs to a zone/view or a Record Group definition. */
export type SearchResultKind = "zone_record" | "group_record";

export type SecretSource = "none" | "config" | "env" | "file";

export interface Server {
  /** Where the others reach it, with the port. */
  addresses: Untrusted[];
  connected: boolean;
  id: string;
  /** Delay of the last batches, in milliseconds, or `null`. */
  lag_ms: number | null;
  /** Last time that it confirmed a batch, or `null`. */
  last_confirmed_at: string | null;
  name: Untrusted;
  /** Batches that it has not confirmed. */
  pending_batches: number;
  /** It is the server that answers. */
  self: boolean;
  /** Start of the connection, or of the time without one. */
  since: string;
  /** Version of the program. */
  software: Untrusted;
  /** Its state, or `null` when this server does not know it. */
  state: SyncState | null;
  version: string;
  warnings: Warning[];
}

export interface ServerConflict extends Problem {
  current: Server;
}

export interface ServerPage {
  items: Server[];
  next_cursor: string | null;
}

export interface ServerSwitch extends Switch {
  version: string;
}

export interface ServerSwitchChange {
  enabled: boolean;
  /** For how long. Required to turn it on, and `null` to turn it off. */
  hours: number | null;
}

export interface Status {
  /** Debug mode of this server. */
  debug: Switch;
  /** State of the local GeoIP MMDB database on this server. */
  geoip: GeoipStatus;
  /** Items whose secret part has not arrived from the other servers. */
  missing_secrets: number;
  peers_connected: number;
  /** The other servers of the group. */
  peers_total: number;
  /** Batches to receive and to send. */
  pending_batches: number;
  /** Logging of every query in this server. */
  query_log: Switch;
  server: Untrusted;
  /** Since when it is in this state. */
  since: string;
  state: SyncState;
  warnings: Warning[];
}

/** Something that logs more than usual, and turns itself off at `until`. */
export interface Switch {
  enabled: boolean;
  /** When it turns itself off, or `null` when it is off or has no end. */
  until: string | null;
}

export interface SwitchConflict extends Problem {
  current: ServerSwitch;
}

/** `waiting`: the first copy is not complete, and the server does not answer queries. `synchronized`: it has the same as all the others. `delayed`: connected, with batches to receive or to send. `partial`: without connection to some servers. `isolated`: without connection to any. */
export type SyncState = "waiting" | "synchronized" | "delayed" | "partial" | "isolated";

export interface SystemKeysBrief {
  backup_key_configured: boolean;
  encrypted_secrets: number;
  group_secret_configured: boolean;
  group_secret_rotating: boolean;
  master_key_fingerprint: string;
}

/** Non-sensitive status of all local operational keys (`master.key`, `backup.key`, `sync.group_secret`). */
export interface SystemKeysStatus {
  backup_key: BackupKeyStatus;
  group_secret: GroupSecretStatus;
  master_key: MasterKeyStatus;
}

/** Multi-tenant workspace with quotas, allowed zone suffixes, and live resource counts (F19). */
export interface Tenant {
  /** Optional DNS suffixes that `tenant_admin` members are restricted to when creating zones (empty means unrestricted). */
  allowed_zone_suffixes: Untrusted[];
  created_at: string;
  description: Untrusted;
  member_count: number;
  name: Untrusted;
  quotas: TenantQuotas;
  record_group_count: number;
  rrset_count: number;
  slug: string;
  version: string;
  zone_count: number;
}

export interface TenantConflict extends Problem {
  current: Tenant;
}

/** Membership of an account inside a Tenant (F19). */
export interface TenantMember {
  role: TenantRole;
  tenant: string;
  username: Untrusted;
  version: string;
}

export interface TenantMemberConflict extends Problem {
  /** The Tenant membership as it is now, or `null` when it does not exist. */
  current: TenantMember | null;
}

export interface TenantMemberInput {
  role: TenantRole;
}

export interface TenantMemberPage {
  items: TenantMember[];
  next_cursor: string | null;
}

export interface TenantPage {
  items: Tenant[];
  next_cursor: string | null;
}

/** Resource quotas configured on a Tenant (`0` means unlimited). */
export interface TenantQuotas {
  max_record_groups: number;
  max_rrsets: number;
  max_views_per_zone: number;
  max_zone_certificates?: number;
  max_zones: number;
}

/** Input for Tenant resource quotas (`0` means unlimited). */
export interface TenantQuotasInput {
  max_record_groups?: number;
  max_rrsets?: number;
  max_views_per_zone?: number;
  max_zone_certificates?: number;
  max_zones?: number;
}

export type TenantRole = "tenant_viewer" | "tenant_editor" | "tenant_admin";

export interface TenantUpdate {
  allowed_zone_suffixes?: Sent[] | null;
  description?: Sent;
  name: Sent;
  quotas?: TenantQuotasInput;
}

/** Install a managed TLS certificate pair or complete a pending server-generated CSR. */
export interface TlsCertificateInstallRequest {
  /** Allow installing an already-expired certificate when explicitly confirmed. */
  allow_expired?: boolean;
  /** Leaf X.509 certificate PEM followed by any intermediate CA certificates. */
  cert_pem: Sent;
  /** Complete the server's pending CSR using `cert_pem`; mutually exclusive with `key_pem`. */
  complete_csr?: boolean;
  /** Private key PEM (PKCS#8, encrypted PKCS#8, SEC1, or PKCS#1). Omit or set `complete_csr: true` to match the pending CSR key. */
  key_pem?: Sent | null;
  /** Optional passphrase to decrypt an encrypted PKCS#8 private key in `key_pem`. */
  passphrase?: Sent | null;
}

/** Result of installing a managed TLS certificate, with any validity warnings. */
export interface TlsCertificateInstallResponse {
  tls: TlsStatus;
  warnings: Untrusted[];
}

export type TlsCsrAlgorithm = "ecdsa-p256" | "ecdsa-p384" | "ed25519" | "rsa-2048" | "rsa-3072" | "rsa-4096";

/** Parameters for generating a local TLS private key and PKCS#10 CSR. */
export interface TlsCsrRequest {
  common_name?: Sent | null;
  key_algorithm?: TlsCsrAlgorithm;
  sans?: Sent[] | null;
}

/** Public metadata and PEM of the generated pending CSR. */
export interface TlsCsrResponse {
  common_name: Untrusted;
  created_at: string;
  csr_pem: Untrusted;
  key_algorithm: string;
  key_bits: number;
  sans: Untrusted[];
}

export type TlsExportFormat = "pkcs8_encrypted_pem" | "pkcs8_pem";

export type TlsExportTarget = "tls" | "acme";

/** Parameters for exporting the server TLS or ACME account private key. */
export interface TlsKeyExportRequest {
  format?: TlsExportFormat;
  /** Encryption passphrase (minimum 12 bytes, required when `format` is `pkcs8_encrypted_pem`). */
  passphrase?: Sent | null;
  target: TlsExportTarget;
}

/** Exported server TLS or ACME account private key material. */
export interface TlsKeyExportResponse {
  /** Public certificate chain PEM when `target` is `tls`; `null` for `acme`. */
  chain_pem: Untrusted | null;
  format: TlsExportFormat;
  private_key_pem: Untrusted;
  target: TlsExportTarget;
}

export interface TlsKeySummary {
  acme_enabled: boolean;
  has_pending_csr: boolean;
  not_after: string | null;
  present: boolean;
  renewal_failing: boolean;
  sha256_fingerprint: string | null;
  source: TlsSource;
}

export type TlsSource = "none" | "file" | "acme" | "managed";

/** Public non-sensitive inspection of the server's active TLS certificate, pending CSR, and ACME account. */
export interface TlsStatus {
  acme: AcmeAccountStatus | null;
  chain_pem: Untrusted | null;
  issuer: Untrusted | null;
  key_algorithm: string | null;
  key_bits: number | null;
  last_attempt: string | null;
  last_error: Untrusted | null;
  not_after: string | null;
  not_before: string | null;
  pending_csr: PendingCsr | null;
  present: boolean;
  renewal_failing: boolean;
  sans: Untrusted[];
  sha256_fingerprint: string | null;
  source: TlsSource;
  subject: Untrusted | null;
}

export interface Token {
  acme_name: Untrusted | null;
  /** It only reads and changes the TXT records of `_acme-challenge`. */
  acme_only: boolean;
  /** Whether the token reaches all Record Groups visible to the account (F19). */
  all_record_groups?: boolean;
  /** Optional opt-in capability subset granted to the token (F19). */
  capabilities?: CapabilityName[] | null;
  /** Optional allowlist of certificate IDs or FQDNs accessible to this token (F23, D-0074). */
  certificates?: string[] | null;
  created_at: string;
  /** Explicit opt-in capability allowing download of zone/record certificate private keys (F23, D-0074). */
  download_zone_certificates?: boolean;
  expires_at: string | null;
  /** Explicit opt-in capability allowing private key export on API and MCP (F20, D-0071). */
  export_private_keys: boolean;
  id: string;
  /** Last use in this server since it started, or `null`. */
  last_used_at: string | null;
  /** Explicit opt-in capability allowing key lifecycle operations on API and MCP (F20, D-0071). */
  manage_keys: boolean;
  name: Untrusted;
  /** Optional explicit list of Record Group names accessible to the token (F19). */
  record_groups?: string[] | null;
  role: Role;
  /** Optional granular record rules restricting operations by domain pattern and record types (F11, mutually exclusive with `acme_only`). */
  rules?: UpdateRule[] | null;
  version: string;
  /** Optional per-zone view restrictions (`@default` or named views; F19). */
  views?: TokenZoneViews[] | null;
  /** The zones that it reaches, or `null` for every zone of the account, also the ones to come. */
  zones: Untrusted[] | null;
}

export interface TokenConflict extends Problem {
  current: Token;
}

export interface TokenPage {
  items: Token[];
  next_cursor: string | null;
}

/** Allowed views of one zone in a Token scope (F19). */
export interface TokenZoneViews {
  views: string[];
  zone: Untrusted;
}

/** Input restricting a Token to specific views of one zone (F19). */
export interface TokenZoneViewsInput {
  views: string[];
  zone: Sent;
}

export interface TransferACLRule {
  cidrs?: string[];
  transports?: ("tcp" | "xot" | "xoq")[];
  tsig_key_names?: Untrusted[];
  view?: Untrusted;
}

export interface TransferACLRuleInput {
  cidrs?: string[];
  transports?: ("tcp" | "xot" | "xoq")[];
  tsig_key_names?: Sent[];
  view?: Sent;
}

export interface TransferStatus {
  expire_at: string | null;
  ixfr_diffs: number;
  ixfr_newest_serial: number;
  ixfr_oldest_serial: number;
  kind: ZoneKind;
  last_attempt: string | null;
  last_error: Untrusted;
  last_refresh: string | null;
  next_refresh: string | null;
  notify_failed: number;
  serial: number;
  state: "pending" | "active" | "expired" | "error";
  transfer?: ZoneTransferConfig | null;
  zone: Untrusted;
  zonemd_status: Untrusted;
}

/** Compact RRset summary attached to a host node in `GET /tree/zone/{zone}`. */
export interface TreeRRsetSummary {
  active: boolean;
  disabled: boolean;
  merged_from?: string[];
  origin: NavigationOrigin;
  overridden: boolean;
  preview: Untrusted[];
  record_count: number;
  source_group: string | null;
  ttl: number;
  type: string;
}

/** Record Group summary node in the Domain Tree root. */
export interface TreeRecordGroupNode {
  description: Untrusted;
  disabled: boolean;
  name: string;
  role?: GroupRole;
  rrset_count: number;
  tenant_id: string | null;
  /** Number of caller-visible zones and named views linked to this Record Group. */
  zone_count: number;
}

/** Virtual TLD folder grouping visible hosted zones in the Domain Tree. */
export interface TreeTldNode {
  tld: Untrusted;
  zone_count: number;
  zones: TreeZoneNode[];
}

/** Accessible view entry of a zone in `GET /tree/zone/{zone}`. */
export interface TreeViewSummary {
  generate_rule_count: number;
  is_default: boolean;
  name: string;
  priority?: number;
  record_groups: string[];
  role: DefaultViewRole;
  rrset_count: number;
}

/** Zone summary fields shared across Domain Tree hierarchy levels. */
export interface TreeZoneLeaf {
  accessible_views: string[];
  default_view_role: DefaultViewRole | null;
  disabled: boolean;
  dnssec: DnssecState;
  generate_rule_count: number;
  kind: ZoneKind;
  name: Untrusted;
  record_groups: string[];
  role: Role;
  rrset_count: number;
  tenant_id: string | null;
}

/** Hosted zone node in the Domain Tree with nested visible subzones. */
export interface TreeZoneNode extends TreeZoneLeaf {
  subzones?: TreeZoneNodeL2[];
}

export interface TreeZoneNodeL2 extends TreeZoneLeaf {
  subzones?: TreeZoneNodeL3[];
}

export interface TreeZoneNodeL3 extends TreeZoneLeaf {
  subzones?: TreeZoneNodeL4[];
}

export interface TreeZoneNodeL4 extends TreeZoneLeaf {
  subzones?: TreeZoneLeaf[];
}

export type TsigAlgorithm = "hmac-sha256" | "hmac-sha512";

export type TsigExportFormat = "base64" | "bind_conf";

export interface TsigKey {
  acme_name: Untrusted | null;
  /** It only changes the TXT records of `_acme-challenge`. */
  acme_only: boolean;
  algorithm: TsigAlgorithm;
  /** Whether this key is eligible for zone transfer ACLs (`!acme_only`, no granular rules, not expired; F20, D-0067). */
  allow_transfer_eligible: boolean;
  created_at: string;
  expires_at: string | null;
  id: string;
  /** The name of the key for the client of DNS UPDATE, which is `name` and the name of the zone. */
  key_name: Untrusted;
  name: string;
  /** The account that created it. If it loses the role in the zone, the key stops working. */
  owner: Untrusted;
  private_status?: TsigPrivateStatus;
  /** Optional granular DNS UPDATE rules restricting operations by domain pattern and record types (F11, mutually exclusive with `acme_only`). */
  rules?: UpdateRule[] | null;
  version: string;
}

export interface TsigKeyConflict extends Problem {
  current: TsigKey;
}

/** Export format selection for a TSIG key secret. */
export interface TsigKeyExportRequest {
  format: TsigExportFormat;
}

/** Exported TSIG key secret in Base64 or BIND configuration format. */
export interface TsigKeyExportResponse {
  algorithm: TsigAlgorithm;
  bind_conf: Untrusted | null;
  format: TsigExportFormat;
  id: string;
  key_name: Untrusted;
  name: string;
  secret: Untrusted | null;
  zone: Untrusted;
}

/** Public TSIG key entry in the global inventory (`GET /keys/tsig`), never including the secret. */
export interface TsigKeyInventoryItem extends TsigKey {
  zone: Untrusted;
}

export interface TsigKeyInventoryPage {
  items: TsigKeyInventoryItem[];
  next_cursor: string | null;
}

export interface TsigKeyPage {
  items: TsigKey[];
  next_cursor: string | null;
}

/** Rotate a TSIG key secret (`secret: null` generates a new random secret; otherwise imports Base64 `secret` or `bind_conf`). */
export interface TsigKeyRotateRequest {
  /** Optional BIND `key` stanza to import as the rotated secret. Mutually exclusive with `secret`. */
  bind_conf?: Sent | null;
  /** Optional Base64 secret to import, or `null` to generate a fresh random secret. Mutually exclusive with `bind_conf`. */
  secret?: Sent | null;
}

/** Scope and expiration update for an existing TSIG key. */
export interface TsigKeyUpdateRequest {
  acme_name: Sent | null;
  acme_only: boolean;
  /** In the future, or `null` for no expiration. */
  expires_at: string | null;
  /** Optional granular DNS UPDATE rules (mutually exclusive with `acme_only`). */
  rules?: UpdateRuleInput[] | null;
}

export interface TsigKeysSummary {
  accessible: boolean;
  expiring_soon: number;
  keys: number;
  missing_private: number;
  zones: number;
}

/** Availability of a TSIG key's secret on this server. */
export type TsigPrivateStatus = "present" | "missing";

/** RFC 2136 DNS UPDATE forwarding policy for a Secondary zone (on a secondary_catalog zone, inherited as a default template by provisioned secondary members; UPDATEs to the catalog zone itself are never forwarded). When enabled is true, at least one allow_cidrs entry or require_tsig=true is required; without allow_cidrs, require_tsig=true mandates local TSIG verification and full key-scope checks, while end-to-end TSIG passthrough for external keys requires allow_cidrs. */
export interface UpdateForwardingPolicy {
  allow_cidrs?: string[];
  enabled?: boolean;
  require_tsig?: boolean;
  target_primary?: Untrusted;
  timeout_seconds?: number;
  transport?: "tcp" | "dot" | "doq";
}

/** Input for RFC 2136 DNS UPDATE forwarding on a Secondary zone (on a secondary_catalog zone, inherited as a default template by provisioned secondary members; UPDATEs to the catalog zone itself are never forwarded). When enabled is true, at least one allow_cidrs entry or require_tsig=true is required; without allow_cidrs, require_tsig=true mandates local TSIG verification and full key-scope checks, while end-to-end TSIG passthrough for external keys requires allow_cidrs. */
export interface UpdateForwardingPolicyInput {
  allow_cidrs?: string[];
  enabled?: boolean;
  require_tsig?: boolean;
  target_primary?: Sent;
  timeout_seconds?: number;
  transport?: "tcp" | "dot" | "doq";
}

export interface UpdateManagedKeyRequest {
  algorithm?: Sent | null;
  description?: Sent | null;
  rotate_on_renew?: boolean;
}

/** Granular record rule restricting operations to a domain pattern (exact name or `*.sub`) and allowed DNS record types (F11, D-0057). */
export interface UpdateRule {
  /** Exact complete DNS name (e.g. `home.example.com`) or wildcard (`*.dyn.example.com`). */
  pattern: Untrusted;
  /** Non-empty list of allowed uppercase DNS record types. */
  types: string[];
}

/** Input for a granular record rule restricting operations to a domain pattern (exact name or `*.sub`) and allowed DNS record types (F11, D-0057). */
export interface UpdateRuleInput {
  /** Exact complete DNS name (e.g. `home.example.com`) or wildcard (`*.dyn.example.com`). */
  pattern: Sent;
  /** Non-empty list of allowed uppercase DNS record types. */
  types: string[];
}

export interface UploadZoneCertRequest {
  allow_expired?: boolean;
  cert_pem: Sent;
  key_id?: Sent | null;
  key_is_global?: boolean;
  passphrase?: Sent | null;
  private_key_pem?: Sent | null;
  record_name?: Sent | null;
}

export interface User extends Account {
  /** An account that is not active does not sign in, and its tokens and TSIG keys do not work. */
  active: boolean;
  created_at: string;
  /** Last time in this server since it started, or `null`. */
  last_sign_in_at: string | null;
  version: string;
}

export interface UserChange {
  active?: boolean;
  administrator?: boolean;
  email?: Sent | null;
  password?: Sent;
}

export interface UserConflict extends Problem {
  current: User;
}

export interface UserPage {
  items: User[];
  next_cursor: string | null;
}

/** A named view of a zone, served to matching client networks or countries. */
export interface View {
  /** Uppercase ISO 3166-1 alpha-2 country codes matched via the local GeoIP database. */
  countries: string[];
  /** Total number of own and active inherited paired `$GENERATE` rules on this named view (F21). */
  generate_rule_count?: number;
  /** Operational warnings for dynamic `$GENERATE` or `Auto-PTR` synthesis on this named view (sanitized for cross-tenant isolation, F21). */
  generate_warnings?: GenerateWarning[];
  /** Non-fatal Record Group composition warnings currently active on this named view (F18). */
  group_warnings?: GroupCompositionWarning[];
  /** Overridden record sets in this view that are not in the answers. */
  inactive: number;
  name: string;
  /** Canonical CIDR prefixes matched against the client IP. */
  networks: string[];
  priority: number;
  /** Private split-horizon view; never evaluates EDNS Client Subnet (RFC 7871, D-0060). */
  private: boolean;
  /** Ordered list of Record Group names attached specifically to this named view (up to 32; F18). */
  record_groups?: string[];
  /** Effective role of the caller on this named view (F19). */
  role?: DefaultViewRole;
  /** Number of overridden record sets stored in this view. */
  sets: number;
  version: string;
}

export interface ViewConflict extends Problem {
  current: View;
}

export interface ViewCreateConflict extends Problem {
  /** What is wrong, item by item and field by field; only with `name_in_use` or `limit_reached`. */
  errors?: Finding[];
}

export interface ViewList {
  /** Named views of the zone, ordered by priority ascending and then name ascending. */
  items: View[];
}

/** Per-view role entry in an explicit-views zone permission (F19). */
export interface ViewPermission {
  role: ViewRole;
  view: string;
}

/** Input for a per-view role entry in an explicit-views zone permission (F19). */
export interface ViewPermissionInput {
  role: ViewRole;
  view: string;
}

export type ViewRole = "none" | "viewer" | "editor";

export interface ViewUpdate {
  /** ISO 3166-1 alpha-2 country codes matched via the local GeoIP database. At least one network or country is required. */
  countries?: string[];
  /** CIDR prefixes matched against the client IP. At least one network or country is required. */
  networks?: string[];
  priority: number;
  /** Mark this view as private/internal so it never evaluates EDNS Client Subnet (default false). */
  private?: boolean;
  /** Ordered list of Record Group names attached specifically to this named view (up to 32; empty array or null detaches all; omit to preserve existing; F18). */
  record_groups?: string[] | null;
}

export type ViewsMode = "all" | "explicit";

export interface WaitingProblem extends Problem {
  /** When the action starts to apply, or `null` while the wait for it has not begun: the zone is still being signed. Only with the code `dnssec_waiting`. */
  available_at?: string | null;
}

/** A state of a server that asks for an administrator. */
export interface Warning {
  code: "clock_skew" | "incompatible_version" | "duplicate_identity" | "snapshot_failed" | "writes_stopped" | "no_administrator" | "certificate_not_renewed" | "backup_disabled" | "backup_failed" | "geoip_unavailable";
  detail: Untrusted;
}

export interface Zone {
  /** Named views of this zone visible to the caller (F19). */
  accessible_views?: string[];
  /** Target zone mirrored by this Zone Alias, or null when not an alias (F11). */
  alias_of?: Untrusted | null;
  /** Dynamic PTR synthesis settings for reverse zones (compatible with DNSSEC via on-the-fly signing, D-0072), or null (F11). */
  auto_ptr?: AutoPTRConfig | null;
  /** Effective fine-grained capabilities of the caller on this zone (F19). */
  capabilities?: ZoneCapabilities;
  /** Operational status of the zone's primary certificate (`default`), or `null` when not configured (F23). */
  certificate_status?: ZoneCertStatus | null;
  /** Optional per-zone override for local zone isolation (F16). Null inherits server dns.confine_to_zone. */
  confine_to_zone?: boolean | null;
  /** Version of the newest change of anything in the zone. It is what a restoration sends in `If-Match`. */
  content_version: string;
  /** Effective role of the caller in the default view (`@default`), or `null` when only named views are accessible (F19). */
  default_view_role?: DefaultViewRole | null;
  /** Whether this zone is administratively disabled from answering DNS queries (F10, default false). */
  disabled?: boolean;
  /** Whether DNS-01 automatic certificates (including per-record self-service) are enabled on this zone (F23). */
  dns01_enabled?: boolean;
  dnssec: DnssecState;
  /** Whether EDNS Client Subnet (RFC 7871) is opted in for public views of this zone (F13, default false). */
  ecs_enabled: boolean;
  /** Total number of own and active inherited paired `$GENERATE` rules on the default view of this zone (F21). */
  generate_rule_count?: number;
  /** Operational warnings for dynamic `$GENERATE` or `Auto-PTR` synthesis on this zone (sanitized for cross-tenant isolation, F21). */
  generate_warnings?: GenerateWarning[];
  /** Non-fatal Record Group composition warnings currently active on this zone (F18). */
  group_warnings?: GroupCompositionWarning[];
  /** Sets that are not in the answers. */
  inactive_rrset_count: number;
  kind: ZoneKind;
  name: Untrusted;
  /** Logging of the queries for this zone, in all the servers. */
  query_log: Switch;
  /** Ordered list of Record Group names attached to this primary zone (up to 32; F18). */
  record_groups?: string[];
  /** Optional per-zone override for RFC 9567 DNS Error Reporting agent domain (F16). Null inherits dns.report_channel; empty string disables. */
  report_channel?: Untrusted | null;
  /** Role of the account in this zone, or of the token when it is less. */
  role: Role;
  rrset_count: number;
  /** Serial of the SOA record, set by the server. */
  serial: number;
  /** Names with a TXT of ACME older than 24 hours, the first 100. Nothing deletes them. */
  stale_challenges: Untrusted[];
  /** Template zone supplying default records for this zone, or null (F11). */
  template?: Untrusted | null;
  /** Optional Tenant slug owning this zone, or `null` for global zones (F19). */
  tenant_id?: string | null;
  transfer?: ZoneTransferConfig | null;
  /** When anything in the zone last changed. */
  updated_at: string;
  /** Version of the zone itself, which a change of its records does not change. */
  version: string;
}

/** Fine-grained administrative capabilities on a zone (F19, specs/022). */
export interface ZoneCapabilities {
  download_certificates?: boolean;
  manage_certificates?: boolean;
  manage_dnssec: boolean;
  manage_generate: boolean;
  manage_groups_binding: boolean;
  manage_options: boolean;
  manage_transfers: boolean;
  manage_tsig: boolean;
  manage_views: boolean;
}

/** Input for fine-grained administrative capabilities on a zone (F19, specs/022). */
export interface ZoneCapabilitiesInput {
  download_certificates?: boolean;
  manage_certificates?: boolean;
  manage_dnssec?: boolean;
  manage_generate?: boolean;
  manage_groups_binding?: boolean;
  manage_options?: boolean;
  manage_transfers?: boolean;
  manage_tsig?: boolean;
  manage_views?: boolean;
}

export interface ZoneCertAcmeAccountInfo {
  account_url?: Untrusted | null;
  algorithm: Untrusted;
  created_at?: string | null;
  directory: Untrusted;
  email?: Untrusted | null;
  key_rolled_at?: string | null;
  key_version: number;
  private_missing: boolean;
  profile: string;
  thumbprint?: Untrusted | null;
  updated_at?: string | null;
}

/** ACME Renewal Information (RFC 9773) suggested renewal window. */
export interface ZoneCertAriWindow {
  cert_id?: Untrusted;
  end: string;
  explanation_url?: Untrusted;
  fetched_at?: string | null;
  retry_after?: string | null;
  selected_at?: string | null;
  start: string;
}

export interface ZoneCertConflictProblem extends Problem {
  errors?: Finding[];
}

/** SHA-256 hex digests of the five PEM artifacts and the canonical `SHA256SUMS` bundle manifest. */
export interface ZoneCertHashes {
  bundle_sha256?: string;
  certificate_sha256?: string;
  fullchain_sha256?: string;
  intermediate_sha256?: string;
  private_key_sha256?: string;
  public_key_sha256?: string;
}

export interface ZoneCertInventoryPage {
  accounts: ZoneCertAcmeAccountInfo[];
  items: ZoneCertificate[];
  next_cursor: string | null;
  page?: number;
  per_page?: number;
  total_count?: number;
  total_pages?: number;
  truncated?: boolean;
}

export type ZoneCertMode = "acme" | "manual";

export interface ZoneCertProfileInfo {
  accept_terms: boolean;
  account?: ZoneCertAcmeAccountInfo | null;
  account_key_algorithm: Untrusted;
  acme_profile?: Untrusted | null;
  ari_enabled: boolean;
  auto_rotate_on_ca_reject: boolean;
  caa_identities: Untrusted[];
  challenge_type: "dns-01" | "dns-account-01" | "dns-persist-01";
  default_key_algorithm?: Untrusted | null;
  directory: Untrusted;
  eab_configured: boolean;
  email?: Untrusted | null;
  name: string;
  pqc_leaf_supported: boolean;
  preferred_chain?: Untrusted | null;
}

export interface ZoneCertProfilesResponse {
  algorithms: AsymmetricAlgorithmInfo[];
  default_enabled: boolean;
  default_profile: string;
  enabled: boolean;
  policy: KeyPolicyPublic;
  profiles: ZoneCertProfileInfo[];
}

export type ZoneCertScope = "zone" | "record";

export type ZoneCertStatus = "disabled" | "waiting_delegation" | "issuing" | "active" | "renewing" | "error" | "caa_blocked" | "paused_record_deleted";

export interface ZoneCertVersionConflict extends Problem {
  current: ZoneCertificate | null;
}

/** Public status, configuration, SANs, and SHA-256 hashes of a zone or per-record certificate (never includes private key material). */
export interface ZoneCertificate {
  acme_profile?: Untrusted | null;
  ari_window?: ZoneCertAriWindow | null;
  cert_id: string;
  created_at?: string | null;
  current_version: number;
  dns01_enabled: boolean;
  enabled: boolean;
  etag?: Untrusted | null;
  extra_sans?: Untrusted[];
  failure_count?: number;
  hashes?: ZoneCertHashes | null;
  include_apex: boolean;
  include_wildcard: boolean;
  issuer?: Untrusted | null;
  key_algorithm?: Untrusted | null;
  key_id?: Untrusted | null;
  key_is_global?: boolean;
  key_version?: number;
  last_attempt_at?: string | null;
  last_error?: Untrusted | null;
  last_error_code?: Untrusted | null;
  mode: ZoneCertMode;
  next_attempt_at?: string | null;
  not_after?: string | null;
  not_before?: string | null;
  profile?: Untrusted | null;
  record_name?: Untrusted | null;
  rotate_on_renew: boolean;
  sans: Untrusted[];
  scope: ZoneCertScope;
  serial?: Untrusted | null;
  status: ZoneCertStatus;
  updated_at?: string | null;
  version?: string | null;
  zone: Untrusted;
}

/** Atomically bound PEM artifacts, private key, hashes, `SHA256SUMS`, and `ETag` for one certificate version. */
export interface ZoneCertificateBundle {
  cert_id: string;
  cert_version: number;
  certificate: Untrusted;
  etag: Untrusted;
  fullchain: Untrusted;
  hashes: ZoneCertHashes;
  intermediate: Untrusted;
  issuer: Untrusted;
  key_algorithm: Untrusted;
  key_id: string;
  key_version: number;
  mode: ZoneCertMode;
  not_after?: string | null;
  not_before?: string | null;
  private_key: Untrusted;
  public_key: Untrusted;
  sans: Untrusted[];
  serial: Untrusted;
  sha256sums: Untrusted;
  zone: Untrusted;
}

export interface ZoneCertificateHistoryPage {
  items: ZoneCertificateVersionSummary[];
  next_cursor: string | null;
  page?: number;
  per_page?: number;
  total_count?: number;
  total_pages?: number;
  truncated?: boolean;
}

export interface ZoneCertificatePage {
  items: ZoneCertificate[];
  next_cursor: string | null;
  page?: number;
  per_page?: number;
  total_count?: number;
  total_pages?: number;
  truncated?: boolean;
}

/** Full PEM artifacts of one historical or active certificate version (private key included only when `include_private=true` and authorized). */
export interface ZoneCertificateVersionDetail {
  acme_profile?: Untrusted | null;
  cert_id: string;
  certificate: Untrusted;
  etag: Untrusted;
  fullchain: Untrusted;
  hashes: ZoneCertHashes;
  intermediate: Untrusted;
  issued_at?: string | null;
  issuer: Untrusted;
  key_algorithm: Untrusted;
  key_id: string;
  key_is_global?: boolean;
  key_version: number;
  mode: ZoneCertMode;
  not_after?: string | null;
  not_before?: string | null;
  private_key?: Untrusted | null;
  profile?: Untrusted | null;
  public_key: Untrusted;
  replaced_at?: string | null;
  revocation_reason?: Untrusted | null;
  revoked_at?: string | null;
  sans: Untrusted[];
  serial: Untrusted;
  sha256sums: Untrusted;
  version: number;
  zone: Untrusted;
}

/** Historical or active certificate version metadata without PEM bodies. */
export interface ZoneCertificateVersionSummary {
  acme_profile?: Untrusted | null;
  cert_id: string;
  etag: Untrusted;
  hashes: ZoneCertHashes;
  issued_at?: string | null;
  issuer: Untrusted;
  key_algorithm: Untrusted;
  key_id: string;
  key_is_global?: boolean;
  key_version: number;
  mode: ZoneCertMode;
  not_after?: string | null;
  not_before?: string | null;
  profile?: Untrusted | null;
  replaced_at?: string | null;
  revocation_reason?: Untrusted | null;
  revoked_at?: string | null;
  sans: Untrusted[];
  serial: Untrusted;
  version: number;
  zone: Untrusted;
}

/** Summary counts of visible zone and record certificates for GET /keys (F23). */
export interface ZoneCertificatesSummary {
  active: number;
  error: number;
  pending: number;
  total: number;
  zones: number;
}

/** Lightweight zone summary returned by `GET /zones?fields=compact` for large zone lists (F22). */
export interface ZoneCompact {
  /** Named views of this zone visible to the caller. */
  accessible_views: string[];
  /** Effective role of the caller in the default view (`@default`), or `null` when only named views are accessible. */
  default_view_role: DefaultViewRole | null;
  /** Whether this zone is administratively disabled from answering DNS queries. */
  disabled: boolean;
  dnssec: DnssecState;
  /** Total number of own and active inherited paired `$GENERATE` rules on the default view of this zone. */
  generate_rule_count: number;
  /** Sets that are not in the answers. */
  inactive_rrset_count: number;
  kind: ZoneKind;
  name: Untrusted;
  /** Ordered list of caller-visible Record Group names attached to this primary zone. */
  record_groups: string[];
  /** Role of the account in this zone, or of the token when it is less. */
  role: Role;
  rrset_count: number;
  /** Optional Tenant slug owning this zone, or `null` for global zones. */
  tenant_id: string | null;
  updated_at: string;
  version: string;
}

export interface ZoneConflict extends Problem {
  current: Zone;
}

export interface ZoneCreateConflict extends Problem {
  /** What is wrong, item by item; present with `zone_exists`. */
  errors?: Finding[];
}

export interface ZoneEcsChange {
  /** Whether EDNS Client Subnet (RFC 7871) is enabled for public views of this zone. */
  enabled: boolean;
}

export type ZoneKind = "primary" | "secondary" | "catalog" | "secondary_catalog";

/** A full Zone object (`fields=full`) or lightweight ZoneCompact summary (`fields=compact`). */
export type ZoneListItem = Zone | ZoneCompact;

export interface ZoneOptionsChange {
  /** Active primary target zone to mirror as a Zone Alias (F11). Requires read access to the target zone; empty string or null clears the alias. */
  alias_of?: Sent | null;
  /** Dynamic PTR synthesis configuration for reverse zones (F11, D-0072). Null or enabled=false disables it. */
  auto_ptr?: AutoPTRConfigInput | null;
  /** Optional per-zone override for local zone isolation (F16). Null clears override to inherit server default. */
  confine_to_zone?: boolean | null;
  /** Administratively disable or enable DNS answers for this zone (F10). */
  disabled?: boolean;
  /** Ordered list of Record Group names attached to this primary zone (up to 32; empty array or null detaches all; F18). */
  record_groups?: string[] | null;
  /** Optional per-zone override for RFC 9567 monitoring agent domain (F16). Empty string disables; null clears override to inherit server default. */
  report_channel?: Sent | null;
  /** Active primary template zone supplying default records (F11). Requires read access to the target zone; empty string or null clears the template. */
  template?: Sent | null;
  /** Optional Tenant slug assignment for this zone (Global Administrator only; empty string or null clears; F19). */
  tenant_id?: Sent | null;
}

export interface ZonePage {
  items: ZoneListItem[];
  next_cursor: string | null;
  /** Current 1-based page number (present in numbered and `all` pagination modes). */
  page?: number;
  /** Requested page size, or returned item count in `all` mode. */
  per_page?: number;
  /** Exact total number of matching zones within the caller's visible scope. */
  total_count?: number;
  /** Total number of pages for the current `per_page` (`0` when `total_count` is `0`, `1` in `all` mode when non-empty). */
  total_pages?: number;
  /** True when `limit=all` or `per_page=all` was capped by the server `api.max_all_items` ceiling. */
  truncated?: boolean;
}

export type ZoneRole = "none" | "viewer" | "editor" | "zone_admin";

export interface ZoneSwitchChange {
  enabled: boolean;
  /** For how long, or `null` for no end and to turn it off. */
  hours: number | null;
}

export interface ZoneTransferChange {
  transfer: ZoneTransferConfigInput | null;
}

export interface ZoneTransferConfig {
  allow_notify?: NotifyACLRule[];
  allow_transfer?: TransferACLRule[];
  also_notify?: NotifyTarget[];
  catalog_uid?: Untrusted;
  group_profiles?: CatalogGroupProfile[];
  max_expire?: number;
  max_refresh?: number;
  max_retry?: number;
  min_expire?: number;
  min_refresh?: number;
  min_retry?: number;
  minimum_refresh?: number;
  notify_zone_ns?: boolean;
  owner_catalog?: Untrusted;
  primaries?: PrimaryEndpoint[];
  update_forwarding?: UpdateForwardingPolicy;
  zonemd_validation?: "disabled" | "warn" | "enforce";
}

export interface ZoneTransferConfigInput {
  allow_notify?: NotifyACLRuleInput[];
  allow_transfer?: TransferACLRuleInput[];
  also_notify?: NotifyTargetInput[];
  group_profiles?: CatalogGroupProfileInput[];
  max_expire?: number;
  max_refresh?: number;
  max_retry?: number;
  min_expire?: number;
  min_refresh?: number;
  min_retry?: number;
  minimum_refresh?: number;
  notify_zone_ns?: boolean;
  primaries?: PrimaryEndpointInput[];
  update_forwarding?: UpdateForwardingPolicyInput;
  zonemd_validation?: "disabled" | "warn" | "enforce";
}

/** Accessible views and optional expanded branch for a zone in the Domain Tree (F22). */
export interface ZoneTree {
  branch: ZoneTreeBranch | null;
  default_view_role: DefaultViewRole | null;
  disabled: boolean;
  dnssec: DnssecState;
  generate_rule_count: number;
  kind: ZoneKind;
  linked_groups: string[];
  role: Role;
  views: TreeViewSummary[];
  zone: Untrusted;
}

/** Paginated lazy expansion of relative subdomain labels inside a zone or view. */
export interface ZoneTreeBranch {
  children: ZoneTreeNode[];
  disabled: boolean;
  generate_rule_count: number;
  linked_groups: string[];
  next_cursor: string | null;
  prefix: Untrusted;
  records: TreeRRsetSummary[];
  total_children: number;
  view: string | null;
}

export interface ZoneTreeNode extends ZoneTreeNodeLeaf {
  children?: ZoneTreeNodeL2[];
}

export interface ZoneTreeNodeL2 extends ZoneTreeNodeLeaf {
  children?: ZoneTreeNodeL3[];
}

export interface ZoneTreeNodeL3 extends ZoneTreeNodeLeaf {
  children?: ZoneTreeNodeLeaf[];
}

/** One hierarchical label node inside an expanded zone/view branch. */
export interface ZoneTreeNodeLeaf {
  child_count: number;
  fqdn: Untrusted;
  group_rrset_count: number;
  has_children: boolean;
  label: Untrusted;
  next_cursor: string | null;
  own_rrset_count: number;
  records: TreeRRsetSummary[];
  relative_name: Untrusted;
  rrset_count: number;
}
