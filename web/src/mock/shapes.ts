import type * as api from "../api/types";
import type { Trusted } from "../untrusted";

/** The shapes of the API as who answers sees them: every text is its own, a plain string. */
export type AccessEntry = Trusted<api.AccessEntry>;
export type Account = Trusted<api.Account>;
export type AcmeAccountRollResponse = Trusted<api.AcmeAccountRollResponse>;
export type AcmeAccountStatus = Trusted<api.AcmeAccountStatus>;
export type AsymmetricAlgorithmInfo = Trusted<api.AsymmetricAlgorithmInfo>;
export type AuditEntry = Trusted<api.AuditEntry>;
export type AutoPTRConfig = Trusted<api.AutoPTRConfig>;
export type BackupKeyStatus = Trusted<api.BackupKeyStatus>;
export type Batch = Trusted<api.Batch>;
export type CatalogMember = Trusted<api.CatalogMember>;
export type CatalogMembers = Trusted<api.CatalogMembers>;
export type Change = Trusted<api.Change>;
export type CloneZoneInput = Trusted<api.CloneZoneInput>;
export type ConfigureZoneCertRequest = Trusted<api.ConfigureZoneCertRequest>;
export type CreateManagedKeyRequest = Trusted<api.CreateManagedKeyRequest>;
export type CreateRecordCertRequest = Trusted<api.CreateRecordCertRequest>;
export type CreatedToken = Trusted<api.CreatedToken>;
export type CreatedTsigKey = Trusted<api.CreatedTsigKey>;
export type CreatedZones = Trusted<api.CreatedZones>;
export type Credentials = Trusted<api.Credentials>;
export type Dnssec = Trusted<api.Dnssec>;
export type DnssecKeyExportRequest = Trusted<api.DnssecKeyExportRequest>;
export type DnssecKeyExportResponse = Trusted<api.DnssecKeyExportResponse>;
export type DnssecKeyImportRequest = Trusted<api.DnssecKeyImportRequest>;
export type DnssecKeyInventoryItem = Trusted<api.DnssecKeyInventoryItem>;
export type DomainTree = Trusted<api.DomainTree>;
export type EditResult = Trusted<api.EditResult>;
export type Finding = Trusted<api.Finding>;
export type GeneratedSecretResponse = Trusted<api.GeneratedSecretResponse>;
export type GeneratePairedPreview = Trusted<api.GeneratePairedPreview>;
export type GeneratePreviewRequest = Trusted<api.GeneratePreviewRequest>;
export type GeneratePreviewResult = Trusted<api.GeneratePreviewResult>;
export type GeneratePreviewRRset = Trusted<api.GeneratePreviewRRset>;
export type GenerateRule = Trusted<api.GenerateRule>;
export type GenerateRuleCreateResult = Trusted<api.GenerateRuleCreateResult>;
export type GenerateRuleInput = Trusted<api.GenerateRuleInput>;
export type GenerateRuleList = Trusted<api.GenerateRuleList>;
export type GenerateSampleRecord = Trusted<api.GenerateSampleRecord>;
export type GenerateWarning = Trusted<api.GenerateWarning>;
export type GroupAttachRequest = Trusted<api.GroupAttachRequest>;
export type GroupBatchRequest = Trusted<api.GroupBatchRequest>;
export type GroupChange = Trusted<api.GroupChange>;
export type GroupCompositionWarning = Trusted<api.GroupCompositionWarning>;
export type GroupDetachRequest = Trusted<api.GroupDetachRequest>;
export type GroupEditResult = Trusted<api.GroupEditResult>;
export type GroupHistoryBatch = Trusted<api.GroupHistoryBatch>;
export type GroupHistoryChange = Trusted<api.GroupHistoryChange>;
export type GroupLinkResult = Trusted<api.GroupLinkResult>;
export type GroupPermission = Trusted<api.GroupPermission>;
export type GroupRRset = Trusted<api.GroupRRset>;
export type GroupRRsetPutRequest = Trusted<api.GroupRRsetPutRequest>;
export type GroupSecretStatus = Trusted<api.GroupSecretStatus>;
export type GroupTargetOutcome = Trusted<api.GroupTargetOutcome>;
export type GroupTree = Trusted<api.GroupTree>;
export type GroupTreeRecord = Trusted<api.GroupTreeRecord>;
export type GroupZoneImpact = Trusted<api.GroupZoneImpact>;
export type GroupZoneLink = Trusted<api.GroupZoneLink>;
export type HistoryChange = Trusted<api.HistoryChange>;
export type ImportZoneInput = Trusted<api.ImportZoneInput>;
export type ImportZoneResult = Trusted<api.ImportZoneResult>;
export type KeyPolicyPublic = Trusted<api.KeyPolicyPublic>;
export type KeysSummary = Trusted<api.KeysSummary>;
export type ManagedKey = Trusted<api.ManagedKey>;
export type ManagedKeyCsrRequest = Trusted<api.ManagedKeyCsrRequest>;
export type ManagedKeyCsrResponse = Trusted<api.ManagedKeyCsrResponse>;
export type ManagedKeyDetail = Trusted<api.ManagedKeyDetail>;
export type ManagedKeyExportRequest = Trusted<api.ManagedKeyExportRequest>;
export type ManagedKeyPrivateResponse = Trusted<api.ManagedKeyPrivateResponse>;
export type ManagedKeyVersion = Trusted<api.ManagedKeyVersion>;
export type ManagedKeysSummary = Trusted<api.ManagedKeysSummary>;
export type MasterKeyRotateRequest = Trusted<api.MasterKeyRotateRequest>;
export type MasterKeyRotateResponse = Trusted<api.MasterKeyRotateResponse>;
export type MasterKeyStatus = Trusted<api.MasterKeyStatus>;
export type MeTenant = Trusted<api.MeTenant>;
export type NewBatch = Trusted<api.NewBatch>;
export type NewCatalogMember = Trusted<api.NewCatalogMember>;
export type NewTenant = Trusted<api.NewTenant>;
export type NewToken = Trusted<api.NewToken>;
export type NewTsigKey = Trusted<api.NewTsigKey>;
export type NewUser = Trusted<api.NewUser>;
export type NewZones = Trusted<api.NewZones>;
export type NotifyResult = Trusted<api.NotifyResult>;
export type PasswordChange = Trusted<api.PasswordChange>;
export type PendingCsr = Trusted<api.PendingCsr>;
export type Permission = Trusted<api.Permission>;
export type PermissionInput = Trusted<api.PermissionInput>;
export type Problem = Trusted<api.Problem>;
export type QueryEntry = Trusted<api.QueryEntry>;
export type ReauthenticateRequest = Trusted<api.ReauthenticateRequest>;
export type ReauthenticateResponse = Trusted<api.ReauthenticateResponse>;
export type RecordGroup = Trusted<api.RecordGroup>;
export type RecordGroupCreateRequest = Trusted<api.RecordGroupCreateRequest>;
export type RecordGroupUpdateRequest = Trusted<api.RecordGroupUpdateRequest>;
export type RestoreTarget = Trusted<api.RestoreTarget>;
export type RevokeZoneCertRequest = Trusted<api.RevokeZoneCertRequest>;
export type RollZoneAcmeAccountKeyRequest = Trusted<api.RollZoneAcmeAccountKeyRequest>;
export type RollZoneAcmeAccountKeyResponse = Trusted<api.RollZoneAcmeAccountKeyResponse>;
export type RotateManagedKeyRequest = Trusted<api.RotateManagedKeyRequest>;
export type RotatedTsigKey = Trusted<api.RotatedTsigKey>;
export type RRset = Trusted<api.RRset>;
export type RRsetInput = Trusted<api.RRsetInput>;
export type RRsetValue = Trusted<api.RRsetValue>;
export type SearchRecordMatch = Trusted<api.SearchRecordMatch>;
export type SearchRecordsPage = Trusted<api.SearchRecordsPage>;
export type Server = Trusted<api.Server>;
export type Status = Trusted<api.Status>;
export type SystemKeysStatus = Trusted<api.SystemKeysStatus>;
export type Tenant = Trusted<api.Tenant>;
export type TenantMember = Trusted<api.TenantMember>;
export type TenantUpdate = Trusted<api.TenantUpdate>;
export type TlsCertificateInstallRequest = Trusted<api.TlsCertificateInstallRequest>;
export type TlsCertificateInstallResponse = Trusted<api.TlsCertificateInstallResponse>;
export type TlsCsrRequest = Trusted<api.TlsCsrRequest>;
export type TlsCsrResponse = Trusted<api.TlsCsrResponse>;
export type TlsKeyExportRequest = Trusted<api.TlsKeyExportRequest>;
export type TlsKeyExportResponse = Trusted<api.TlsKeyExportResponse>;
export type TlsStatus = Trusted<api.TlsStatus>;
export type Token = Trusted<api.Token>;
export type TokenZoneViews = Trusted<api.TokenZoneViews>;
export type TransferStatus = Trusted<api.TransferStatus>;
export type TreeRecordGroupNode = Trusted<api.TreeRecordGroupNode>;
export type TreeRRsetSummary = Trusted<api.TreeRRsetSummary>;
export type TreeTldNode = Trusted<api.TreeTldNode>;
export type TreeViewSummary = Trusted<api.TreeViewSummary>;
export type TreeZoneLeaf = Trusted<api.TreeZoneLeaf>;
export type TreeZoneNode = Trusted<api.TreeZoneNode>;
export type TsigKey = Trusted<api.TsigKey>;
export type TsigKeyExportRequest = Trusted<api.TsigKeyExportRequest>;
export type TsigKeyExportResponse = Trusted<api.TsigKeyExportResponse>;
export type TsigKeyInventoryItem = Trusted<api.TsigKeyInventoryItem>;
export type TsigKeyRotateRequest = Trusted<api.TsigKeyRotateRequest>;
export type TsigKeyUpdateRequest = Trusted<api.TsigKeyUpdateRequest>;
export type UpdateManagedKeyRequest = Trusted<api.UpdateManagedKeyRequest>;
export type UpdateRule = Trusted<api.UpdateRule>;
export type UploadZoneCertRequest = Trusted<api.UploadZoneCertRequest>;
export type UserChange = Trusted<api.UserChange>;
export type User = Trusted<api.User>;
export type View = Trusted<api.View>;
export type ViewList = Trusted<api.ViewList>;
export type Zone = Trusted<api.Zone>;
export type ZoneCertAcmeAccountInfo = Trusted<api.ZoneCertAcmeAccountInfo>;
export type ZoneCertAriWindow = Trusted<api.ZoneCertAriWindow>;
export type ZoneCertHashes = Trusted<api.ZoneCertHashes>;
export type ZoneCertInventoryPage = Trusted<api.ZoneCertInventoryPage>;
export type ZoneCertProfileInfo = Trusted<api.ZoneCertProfileInfo>;
export type ZoneCertProfilesResponse = Trusted<api.ZoneCertProfilesResponse>;
export type ZoneCertificate = Trusted<api.ZoneCertificate>;
export type ZoneCertificateBundle = Trusted<api.ZoneCertificateBundle>;
export type ZoneCertificateVersionDetail = Trusted<api.ZoneCertificateVersionDetail>;
export type ZoneCertificateVersionSummary = Trusted<api.ZoneCertificateVersionSummary>;
export type ZoneCertificatesSummary = Trusted<api.ZoneCertificatesSummary>;
export type ZoneCompact = Trusted<api.ZoneCompact>;
export type ZoneOptionsChange = Trusted<api.ZoneOptionsChange>;
export type ZoneTransferChange = Trusted<api.ZoneTransferChange>;
export type ZoneTransferConfig = Trusted<api.ZoneTransferConfig>;
export type ZoneTree = Trusted<api.ZoneTree>;
export type ZoneTreeBranch = Trusted<api.ZoneTreeBranch>;
export type ZoneTreeNode = Trusted<api.ZoneTreeNode>;
export type {
  CapabilityName,
  DefaultViewRole,
  Denial,
  DnssecAction,
  DnssecDsState,
  DnssecExportFormat,
  DnssecKey,
  DnssecOptions,
  DnssecPrivateStatus,
  DnssecState,
  GenerateMode,
  GenerateOverrideMode,
  GeneratePreviewSource,
  GenerateRuleStatus,
  GenerateSamplePosition,
  GenerateWarningCode,
  GroupPermissionInput,
  GroupRole,
  ImportGenerateMode,
  ManagedKeyExportFormat,
  ManagedKeyVersionStatus,
  NavigationOrigin,
  NewView,
  Origin,
  Page,
  PqcKeyFormat,
  RevocationReason,
  Role,
  SearchMatchMode,
  SearchResultKind,
  SearchScope,
  SearchSource,
  SecretSource,
  ServerSwitch,
  ServerSwitchChange,
  Switch,
  SyncState,
  TenantMemberInput,
  TenantQuotas,
  TenantRole,
  TlsCsrAlgorithm,
  TlsExportFormat,
  TlsExportTarget,
  TlsSource,
  TsigAlgorithm,
  TsigExportFormat,
  ViewPermission,
  ViewRole,
  ViewsMode,
  ViewUpdate,
  ZoneCapabilities,
  ZoneCertMode,
  ZoneCertScope,
  ZoneCertStatus,
  ZoneEcsChange,
  ZoneKind,
  ZoneRole,
  ZoneSwitchChange,
} from "../api/types";
