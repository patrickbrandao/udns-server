package mcp

import (
	"encoding/json/jsontext"
	"errors"
	"net/http"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// ToolAnnotations communicates safety hints to MCP clients (MCP 2025-03-26).
type ToolAnnotations struct {
	Title           string `json:"title"`
	ReadOnlyHint    bool   `json:"readOnlyHint"`
	DestructiveHint bool   `json:"destructiveHint"`
	IdempotentHint  bool   `json:"idempotentHint"`
	OpenWorldHint   bool   `json:"openWorldHint"`
}

// Tool is an MCP tool entry returned by tools/list.
// Every definition is static and never incorporates zone or record data (specs/012:51).
type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema map[string]any  `json:"inputSchema"`
	Annotations ToolAnnotations `json:"annotations"`
}

type keyPolicy uint8

const (
	keyPolicyNone keyPolicy = iota
	keyPolicyRead
	keyPolicyLifecycle
	keyPolicyExport
)

type toolSpec struct {
	def                      Tool
	minRole                  auth.Role
	minGroupRole             auth.GroupRole
	globalAdmin              bool // requires auth.ManageServer (all-zones administrator token)
	tenantAdminAllowed       bool // usable by globalAdmin or tenant_admin (specs/022 §2)
	acmeAllowed              bool // usable by an acme_only or rules-restricted token
	viewsRuleAllowed         bool // usable by a rules-restricted token that also has explicit views
	requiresZone             bool // tool targets a single zone (requires at least one accessible zone in tools/list unless globalAdmin)
	requiresGroupBind        bool // tool attaches/detaches groups on zones (requires ManageGroupsBinding capability)
	requiresDNSSECManage     bool // requires ManageDNSSEC capability on at least one zone (or globalAdmin)
	requiresTSIGRead         bool // requires ReadTSIGKeys on at least one zone (or globalAdmin)
	requiresTSIGManage       bool // requires ManageTSIG capability on at least one zone (or globalAdmin)
	requiresGenerateManage   bool // requires Editor + ManageGenerate capability on at least one zone/view (or globalAdmin)
	requiresZoneCertManage   bool // requires ManageCertificates capability or dns01_enabled editor self-service (or globalAdmin)
	requiresZoneCertDownload bool // requires DownloadCertificates capability or dns01_enabled editor self-service (or globalAdmin)
	zoneCertPrivate          bool // gated by mcp.zone_certificates_private_key (default true)
	zoneCertRulesAllowed     bool // usable by granular-rule or cert-scoped tokens (never ACME-only)
	keyPolicy                keyPolicy
	write                    bool
	noCache                  bool // sets Pragma: no-cache in addition to Cache-Control: no-store
	run                      func(s *Server, r *request, args jsontext.Value) (any, error)
}

// catalog holds the 73 tools defined in specs/012, specs/020, specs/021, specs/022, specs/023, specs/024, specs/025, D-0055, D-0069, D-0070, D-0071, D-0072, and D-0073.
// Accounts, passwords, tokens, and permissions remain strictly excluded from MCP (specs/012:36-37).
var catalog = []toolSpec{
	{
		def: Tool{
			Name:        "list_zones",
			Description: "List DNS zones visible to the authenticated token in canonical order, with optional search, compact mode, numbered pagination, cursor pagination, or list-all mode (limit/per_page=\"all\").",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"search":    map[string]any{"type": "string", "minLength": 1, "maxLength": 255, "description": "Filter zones whose name contains this text."},
					"query_log": map[string]any{"type": "boolean", "description": "Filter zones by query logging status."},
					"fields":    map[string]any{"type": "string", "enum": []string{"full", "compact"}, "description": "Response detail level: \"full\" (default) or \"compact\"."},
					"page":      map[string]any{"type": "integer", "minimum": 1, "maximum": 1000000, "description": "1-based page number (mutually exclusive with cursor)."},
					"per_page":  map[string]any{"oneOf": []any{map[string]any{"type": "integer", "minimum": 1, "maximum": 1000}, map[string]any{"const": "all"}}, "description": "Items per page (1-1000) or \"all\" (capped by api.max_all_items)."},
					"cursor":    map[string]any{"type": "string", "description": "Opaque pagination cursor returned by a previous call (mutually exclusive with page and \"all\")."},
					"limit":     map[string]any{"oneOf": []any{map[string]any{"type": "integer", "minimum": 1, "maximum": 1000}, map[string]any{"const": "all"}}, "description": "Maximum number of zones to return (1-1000, default 100) or \"all\" (capped by api.max_all_items)."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "List zones",
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		minRole:      auth.Viewer,
		acmeAllowed:  true,
		requiresZone: false,
		run:          (*Server).toolListZones,
	},
	{
		def: Tool{
			Name:        "get_zone",
			Description: "Read metadata, DNSSEC status, serial, version, and content_version of a single zone.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone"},
				"properties": map[string]any{
					"zone": map[string]any{"type": "string", "description": "Complete DNS zone name, such as example.com."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Get zone",
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		minRole:      auth.Viewer,
		acmeAllowed:  true,
		requiresZone: true,
		run:          (*Server).toolGetZone,
	},
	{
		def: Tool{
			Name:        "list_views",
			Description: "List named views of a zone accessible to the authenticated token in priority order, along with the effective role in each view.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone"},
				"properties": map[string]any{
					"zone": map[string]any{"type": "string", "description": "Complete DNS zone name, such as example.com."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "List zone views",
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		minRole:          auth.Viewer,
		acmeAllowed:      false,
		viewsRuleAllowed: true,
		requiresZone:     true,
		run:              (*Server).toolListViews,
	},
	{
		def: Tool{
			Name:        "list_records",
			Description: "List record sets (RRsets) of a zone in canonical order, with optional name, type, search, active, numbered pagination, cursor pagination, or list-all mode (limit/per_page=\"all\").",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone"},
				"properties": map[string]any{
					"zone":              map[string]any{"type": "string", "description": "Complete DNS zone name."},
					"view":              map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Optional named view identifier (omit for the default view)."},
					"name":              map[string]any{"type": "string", "description": "Exact record name relative to the zone (@ for apex)."},
					"type":              map[string]any{"type": "string", "description": "Record type in uppercase, such as A, AAAA, CNAME, MX, or TXT."},
					"search":            map[string]any{"type": "string", "minLength": 1, "maxLength": 255, "description": "Filter records whose relative name contains this text."},
					"active":            map[string]any{"type": "boolean", "description": "Filter by active or inactive status."},
					"include_inherited": map[string]any{"type": "boolean", "description": "When true, include effective and overridden records inherited from attached record groups (default false)."},
					"page":              map[string]any{"type": "integer", "minimum": 1, "maximum": 1000000, "description": "1-based page number (mutually exclusive with cursor)."},
					"per_page":          map[string]any{"oneOf": []any{map[string]any{"type": "integer", "minimum": 1, "maximum": 1000}, map[string]any{"const": "all"}}, "description": "Items per page (1-1000) or \"all\" (capped by api.max_all_items)."},
					"cursor":            map[string]any{"type": "string", "description": "Opaque pagination cursor (mutually exclusive with page and \"all\")."},
					"limit":             map[string]any{"oneOf": []any{map[string]any{"type": "integer", "minimum": 1, "maximum": 1000}, map[string]any{"const": "all"}}, "description": "Maximum number of record sets to return (1-1000, default 100) or \"all\" (capped by api.max_all_items)."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "List records",
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		minRole:      auth.Viewer,
		acmeAllowed:  true,
		requiresZone: true,
		run:          (*Server).toolListRecords,
	},
	{
		def: Tool{
			Name:        "apply_changes",
			Description: "Apply an atomic batch of record set puts and deletes to a zone with optimistic version checking and optional dry_run.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone", "changes"},
				"properties": map[string]any{
					"zone":    map[string]any{"type": "string", "description": "Complete DNS zone name."},
					"view":    map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Optional named view identifier (omit for the default view)."},
					"dry_run": map[string]any{"type": "boolean", "description": "When true, validate and preview changes without writing."},
					"changes": map[string]any{
						"type":     "array",
						"minItems": 1,
						"maxItems": 1000,
						"items": map[string]any{
							"type":     "object",
							"required": []string{"op", "name", "type", "version"},
							"properties": map[string]any{
								"op":                     map[string]any{"type": "string", "enum": []string{"put", "delete"}},
								"name":                   map[string]any{"type": "string", "description": "Relative owner name (@ for apex)."},
								"type":                   map[string]any{"type": "string", "description": "Record type in uppercase."},
								"version":                map[string]any{"type": []string{"string", "null"}, "description": "Version read from the set, or null when creating a new set with put."},
								"ttl":                    map[string]any{"type": "integer", "minimum": 0, "maximum": 2147483647, "description": "TTL in seconds (put only; default 3600)."},
								"records":                map[string]any{"type": "array", "minItems": 1, "maxItems": 2500, "items": map[string]any{"type": "string"}, "description": "Record data values (put only)."},
								"disabled":               map[string]any{"type": "boolean", "description": "Disable this record set from DNS answers, DNSSEC, and AXFR (put only)."},
								"comment":                map[string]any{"type": []string{"string", "null"}, "maxLength": 500, "description": "Optional operator comment (put only)."},
								"expires_at":             map[string]any{"type": []string{"string", "null"}, "description": "Optional UTC RFC 3339 instant for automatic removal (put only)."},
								"auto_hints":             map[string]any{"type": "boolean", "description": "Automatically synchronize ipv4hint/ipv6hint on SVCB/HTTPS records (put only)."},
								"sync_ptr":               map[string]any{"type": "boolean", "description": "Synchronize reverse PTR records for A/AAAA edits."},
								"weights":                map[string]any{"type": []string{"array", "null"}, "maxItems": 2500, "items": map[string]any{"type": "integer", "minimum": 1, "maximum": 4294967295}, "description": "Positive per-record weights for Weighted Round Robin on A/AAAA (put only)."},
								"override_groups":        map[string]any{"type": "boolean", "description": "When true, prevent record groups with merge=true from merging into this explicit record set (put only)."},
								"auto_certificate":       map[string]any{"type": "boolean", "description": "Automatically create/link a dedicated TLS certificate for this record in the default view (put only)."},
								"certificate_key_id":     map[string]any{"type": []string{"string", "null"}, "maxLength": 128, "description": "Optional managed key ID for the record certificate (put only)."},
								"certificate_profile":    map[string]any{"type": []string{"string", "null"}, "maxLength": 64, "description": "Optional ACME profile for the record certificate (put only)."},
								"certificate_extra_sans": map[string]any{"type": []string{"array", "null"}, "maxItems": 100, "items": map[string]any{"type": "string"}, "description": "Optional extra SANs within the zone for the record certificate (put only)."},
							},
							"additionalProperties": false,
						},
					},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Apply record changes",
				ReadOnlyHint:    false,
				DestructiveHint: false,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		minRole:      auth.Editor,
		acmeAllowed:  true,
		requiresZone: true,
		write:        true,
		run:          (*Server).toolApplyChanges,
	},
	{
		def: Tool{
			Name:        "get_history",
			Description: "Read the change history of a zone from newest to oldest, excluding secrets, TSIG keys, and permissions.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone"},
				"properties": map[string]any{
					"zone":   map[string]any{"type": "string", "description": "Complete DNS zone name."},
					"view":   map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Optional named view identifier (omit for all accessible views)."},
					"name":   map[string]any{"type": "string", "description": "Filter by relative record name."},
					"type":   map[string]any{"type": "string", "description": "Filter by uppercase record type."},
					"cursor": map[string]any{"type": "string", "description": "Opaque pagination cursor."},
					"limit":  map[string]any{"type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum number of batches to return (default 100)."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Get zone history",
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		minRole:      auth.Viewer,
		acmeAllowed:  false,
		requiresZone: true,
		run:          (*Server).toolGetHistory,
	},
	{
		def: Tool{
			Name:        "restore",
			Description: "Restore a record set, batch, or whole zone to an earlier state from history. Requires the read content_version unless dry_run is true.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone", "scope", "batch"},
				"properties": map[string]any{
					"zone":    map[string]any{"type": "string", "description": "Complete DNS zone name."},
					"view":    map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Optional named view identifier (omit for the default view)."},
					"scope":   map[string]any{"type": "string", "enum": []string{"rrset", "batch", "instant"}},
					"batch":   map[string]any{"type": "string", "description": "History batch ID to restore from."},
					"name":    map[string]any{"type": "string", "description": "Relative record name (required when scope is rrset)."},
					"type":    map[string]any{"type": "string", "description": "Uppercase record type (required when scope is rrset)."},
					"value":   map[string]any{"type": "string", "enum": []string{"before", "after"}, "description": "Whether to restore values before or after the batch (optional for rrset/batch; default before)."},
					"version": map[string]any{"type": "string", "description": "Current content_version of the zone (required when dry_run is false)."},
					"dry_run": map[string]any{"type": "boolean", "description": "When true, preview the restoration without writing."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Restore zone records",
				ReadOnlyHint:    false,
				DestructiveHint: false,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		minRole:      auth.Editor,
		acmeAllowed:  false,
		requiresZone: true,
		write:        true,
		run:          (*Server).toolRestore,
	},
	{
		def: Tool{
			Name:        "create_zone",
			Description: "Create a new authoritative DNS zone with initial SOA and NS records. Requires a global administrator or tenant administrator token.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"name", "nameservers", "contact"},
				"properties": map[string]any{
					"name":             map[string]any{"type": "string", "description": "Complete DNS zone name to create, such as example.com."},
					"nameservers":      map[string]any{"type": "array", "minItems": 1, "maxItems": 20, "items": map[string]any{"type": "string"}, "description": "Authoritative nameserver hostnames, each ending in a dot."},
					"contact":          map[string]any{"type": "string", "description": "SOA contact mailbox in DNS format ending in a dot, such as hostmaster.example.net."},
					"tenant_id":        map[string]any{"type": []string{"string", "null"}, "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Optional tenant slug for the new zone (required for tenant administrators)."},
					"auto_certificate": map[string]any{"type": "boolean", "description": "Enable or disable automatic wildcard TLS certificate issuance on the new zone (defaults to zone_certificates.default_enabled)."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Create zone",
				ReadOnlyHint:    false,
				DestructiveHint: false,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		minRole:            auth.Administrator,
		tenantAdminAllowed: true,
		acmeAllowed:        false,
		requiresZone:       false,
		write:              true,
		run:                (*Server).toolCreateZone,
	},
	{
		def: Tool{
			Name:        "delete_zone",
			Description: "Permanently delete a DNS zone and all of its records. Requires a global administrator or tenant administrator token, the read version, and confirm_zone matching the exact zone name.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone", "confirm_zone", "version"},
				"properties": map[string]any{
					"zone":         map[string]any{"type": "string", "description": "Complete DNS zone name to delete."},
					"confirm_zone": map[string]any{"type": "string", "description": "Must match the exact zone name to confirm deletion."},
					"version":      map[string]any{"type": "string", "description": "Current version of the zone as read from get_zone."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Delete zone",
				ReadOnlyHint:    false,
				DestructiveHint: true,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		minRole:            auth.Administrator,
		tenantAdminAllowed: true,
		acmeAllowed:        false,
		requiresZone:       false,
		write:              true,
		run:                (*Server).toolDeleteZone,
	},
	{
		def: Tool{
			Name:        "get_dnssec",
			Description: "Read DNSSEC state, public keys, DS records, and warnings for a zone. Private keys are never returned.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone"},
				"properties": map[string]any{
					"zone": map[string]any{"type": "string", "description": "Complete DNS zone name."},
					"view": map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Optional named view identifier (omit for the default view)."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Get DNSSEC state",
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		minRole:      auth.Viewer,
		acmeAllowed:  false,
		requiresZone: true,
		run:          (*Server).toolGetDNSSEC,
	},
	{
		def: Tool{
			Name:        "get_servers",
			Description: "List servers in the synchronization group and their live synchronization state. Requires a global administrator token.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"cursor": map[string]any{"type": "string", "description": "Opaque pagination cursor."},
					"limit":  map[string]any{"type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum number of servers to return (default 100)."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Get group servers",
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		minRole:      auth.Administrator,
		globalAdmin:  true,
		acmeAllowed:  false,
		requiresZone: false,
		run:          (*Server).toolGetServers,
	},
	{
		def: Tool{
			Name:        "import_zone",
			Description: "Import DNS records into a primary zone from BIND RFC 1035 or cloud JSON formats (Route 53, Cloudflare, GCP, Azure, Technitium) with optional dry_run and overwrite, preserving disabled and comment metadata.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone", "content"},
				"properties": map[string]any{
					"zone":          map[string]any{"type": "string", "description": "Complete DNS zone name."},
					"view":          map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Optional named view identifier (omit for the default view)."},
					"content":       map[string]any{"type": "string", "description": "Zone file or cloud JSON content to import."},
					"format":        map[string]any{"type": "string", "enum": []string{"auto", "bind", "route53", "cloudflare", "gcp", "azure", "technitium"}, "description": "Input format (default auto)."},
					"overwrite":     map[string]any{"type": "boolean", "description": "When true, remove existing non-apex records absent from the import."},
					"dry_run":       map[string]any{"type": "boolean", "description": "When true, validate and preview without writing."},
					"generate_mode": map[string]any{"type": "string", "enum": []string{"dynamic", "expand"}, "description": "How BIND $GENERATE directives are imported: dynamic (default, requires manage_generate) or expand (up to 4096 records)."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Import zone records",
				ReadOnlyHint:    false,
				DestructiveHint: false,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		minRole:      auth.Editor,
		acmeAllowed:  false,
		requiresZone: true,
		write:        true,
		run:          (*Server).toolImportZone,
	},
	{
		def: Tool{
			Name:        "export_zone",
			Description: "Export active records and active $GENERATE directives of a zone as an RFC 1035 BIND zone file (including disabled and comment metadata).",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone"},
				"properties": map[string]any{
					"zone": map[string]any{"type": "string", "description": "Complete DNS zone name."},
					"view": map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Optional named view identifier (omit for the default view)."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Export zone",
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		minRole:      auth.Viewer,
		acmeAllowed:  false,
		requiresZone: true,
		run:          (*Server).toolExportZone,
	},
	{
		def: Tool{
			Name:        "list_record_groups",
			Description: "List reusable record groups visible to the authenticated token in name order, with optional search and pagination.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"search": map[string]any{"type": "string", "minLength": 1, "maxLength": 255, "description": "Filter record groups whose name or description contains this text."},
					"cursor": map[string]any{"type": "string", "description": "Opaque pagination cursor returned by a previous call."},
					"limit":  map[string]any{"type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum number of record groups to return (default 100)."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "List record groups",
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		minGroupRole: auth.GroupViewer,
		acmeAllowed:  false,
		requiresZone: false,
		run:          (*Server).toolListRecordGroups,
	},
	{
		def: Tool{
			Name:        "get_record_group",
			Description: "Read metadata, counts, version, content_version, and visible linked zones of a reusable record group.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"name"},
				"properties": map[string]any{
					"name": map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Record group identifier."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Get record group",
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		minGroupRole: auth.GroupViewer,
		acmeAllowed:  false,
		requiresZone: false,
		run:          (*Server).toolGetRecordGroup,
	},
	{
		def: Tool{
			Name:        "create_record_group",
			Description: "Create a new reusable record group. Requires a global administrator or tenant administrator token.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"name"},
				"properties": map[string]any{
					"name":          map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Unique record group identifier."},
					"description":   map[string]any{"type": "string", "maxLength": 500, "description": "Optional human-readable description."},
					"disabled":      map[string]any{"type": "boolean", "description": "When true, pause serving records from this group without detaching it."},
					"allow_apex_ns": map[string]any{"type": "boolean", "description": "When true, allow apex (@) NS record sets inside this group."},
					"tenant_id":     map[string]any{"type": []string{"string", "null"}, "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Optional tenant slug for the new record group (required for tenant administrators)."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Create record group",
				ReadOnlyHint:    false,
				DestructiveHint: false,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		minRole:            auth.Administrator,
		tenantAdminAllowed: true,
		acmeAllowed:        false,
		requiresZone:       false,
		write:              true,
		run:                (*Server).toolCreateRecordGroup,
	},
	{
		def: Tool{
			Name:        "update_record_group",
			Description: "Update metadata (description, disabled, allow_apex_ns) of a reusable record group with optimistic version checking. Requires group_admin, tenant_admin, or global administrator permission.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"name", "version"},
				"properties": map[string]any{
					"name":          map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Record group identifier."},
					"version":       map[string]any{"type": "string", "description": "Current metadata version read from get_record_group."},
					"description":   map[string]any{"type": "string", "maxLength": 500, "description": "Updated human-readable description."},
					"disabled":      map[string]any{"type": "boolean", "description": "When true, pause serving records from this group without detaching it."},
					"allow_apex_ns": map[string]any{"type": "boolean", "description": "When true, allow apex (@) NS record sets inside this group."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Update record group",
				ReadOnlyHint:    false,
				DestructiveHint: false,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		minGroupRole: auth.GroupAdmin,
		acmeAllowed:  false,
		requiresZone: false,
		write:        true,
		run:          (*Server).toolUpdateRecordGroup,
	},
	{
		def: Tool{
			Name:        "delete_record_group",
			Description: "Permanently delete a reusable record group. Requires group_admin, tenant_admin, or global administrator permission, the read version, and confirm matching the exact group name. Refuses when attached to zones unless force is true.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"name", "confirm", "version"},
				"properties": map[string]any{
					"name":    map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Record group identifier to delete."},
					"confirm": map[string]any{"type": "string", "description": "Must match the exact record group name to confirm deletion."},
					"version": map[string]any{"type": "string", "description": "Current metadata version read from get_record_group."},
					"force":   map[string]any{"type": "boolean", "description": "When true, detach the group from all linked zones and views before deleting it."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Delete record group",
				ReadOnlyHint:    false,
				DestructiveHint: true,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		minGroupRole: auth.GroupAdmin,
		acmeAllowed:  false,
		requiresZone: false,
		write:        true,
		run:          (*Server).toolDeleteRecordGroup,
	},
	{
		def: Tool{
			Name:        "list_group_records",
			Description: "List record sets stored in a reusable record group in canonical order, with optional search, type, and pagination filters.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"name"},
				"properties": map[string]any{
					"name":   map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Record group identifier."},
					"search": map[string]any{"type": "string", "minLength": 1, "maxLength": 255, "description": "Filter group records whose relative owner name contains this text."},
					"type":   map[string]any{"type": "string", "description": "Record type in uppercase, such as A, AAAA, CNAME, MX, or TXT."},
					"cursor": map[string]any{"type": "string", "description": "Opaque pagination cursor."},
					"limit":  map[string]any{"type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum number of group record sets to return (default 100)."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "List group records",
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		minGroupRole: auth.GroupViewer,
		acmeAllowed:  false,
		requiresZone: false,
		run:          (*Server).toolListGroupRecords,
	},
	{
		def: Tool{
			Name:        "apply_group_changes",
			Description: "Apply an atomic batch of record set puts and deletes to a reusable record group with optimistic version checking, optional dry_run, and linked-zone impact summary. Requires group editor, group_admin, tenant_admin, or global administrator permission.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"name", "changes"},
				"properties": map[string]any{
					"name":    map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Record group identifier."},
					"dry_run": map[string]any{"type": "boolean", "description": "When true, validate and preview changes and impacted zones without writing."},
					"changes": map[string]any{
						"type":     "array",
						"minItems": 1,
						"maxItems": 1000,
						"items": map[string]any{
							"type":     "object",
							"required": []string{"op", "name", "type", "version"},
							"properties": map[string]any{
								"op":         map[string]any{"type": "string", "enum": []string{"put", "delete"}},
								"name":       map[string]any{"type": "string", "description": "Relative owner name (@ for apex, www, _dmarc, *)."},
								"type":       map[string]any{"type": "string", "description": "Record type in uppercase (SOA is forbidden; apex NS requires allow_apex_ns)."},
								"version":    map[string]any{"type": []string{"string", "null"}, "description": "Version read from the set, or null when creating a new set with put."},
								"ttl":        map[string]any{"type": "integer", "minimum": 0, "maximum": 2147483647, "description": "TTL in seconds (put only; default 3600)."},
								"records":    map[string]any{"type": "array", "minItems": 1, "maxItems": 2500, "items": map[string]any{"type": "string"}, "description": "Record data values, optionally using {{zone}} or {{zone_fqdn}} (put only)."},
								"merge":      map[string]any{"type": "boolean", "description": "When true, merge and deduplicate records with higher-priority layers (put only; refused on CNAME/DNAME/SOA)."},
								"disabled":   map[string]any{"type": "boolean", "description": "Disable this record set (put only)."},
								"comment":    map[string]any{"type": []string{"string", "null"}, "maxLength": 500, "description": "Optional operator comment (put only)."},
								"expires_at": map[string]any{"type": []string{"string", "null"}, "description": "Optional UTC RFC 3339 instant for automatic removal (put only)."},
								"auto_hints": map[string]any{"type": "boolean", "description": "Automatically synchronize ipv4hint/ipv6hint on SVCB/HTTPS records (put only)."},
								"weights":    map[string]any{"type": []string{"array", "null"}, "maxItems": 2500, "items": map[string]any{"type": "integer", "minimum": 1, "maximum": 4294967295}, "description": "Positive per-record weights for Weighted Round Robin on A/AAAA (put only)."},
							},
							"additionalProperties": false,
						},
					},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Apply group record changes",
				ReadOnlyHint:    false,
				DestructiveHint: false,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		minGroupRole: auth.GroupEditor,
		acmeAllowed:  false,
		requiresZone: false,
		write:        true,
		run:          (*Server).toolApplyGroupChanges,
	},
	{
		def: Tool{
			Name:        "attach_record_group",
			Description: "Attach a reusable record group to one or more primary zones or named views in a single atomic batch.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"name", "targets"},
				"properties": map[string]any{
					"name":     map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Record group identifier."},
					"position": map[string]any{"type": []string{"integer", "null"}, "minimum": 0, "maximum": 31, "description": "Optional 0-based priority index (omit or null to append)."},
					"targets": map[string]any{
						"type":     "array",
						"minItems": 1,
						"maxItems": 1000,
						"items": map[string]any{
							"type":     "object",
							"required": []string{"zone"},
							"properties": map[string]any{
								"zone": map[string]any{"type": "string", "description": "Complete primary DNS zone name."},
								"view": map[string]any{"type": []string{"string", "null"}, "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Optional named view identifier (omit or null for default view)."},
							},
							"additionalProperties": false,
						},
					},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Attach record group",
				ReadOnlyHint:    false,
				DestructiveHint: false,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		minRole:           auth.Editor,
		minGroupRole:      auth.GroupViewer,
		acmeAllowed:       false,
		requiresZone:      true,
		requiresGroupBind: true,
		write:             true,
		run:               (*Server).toolAttachRecordGroup,
	},
	{
		def: Tool{
			Name:        "detach_record_group",
			Description: "Detach a reusable record group from one or more primary zones or named views, optionally materializing its effective records into each target.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"name", "targets"},
				"properties": map[string]any{
					"name":        map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Record group identifier."},
					"materialize": map[string]any{"type": "boolean", "description": "When true, copy effective records from this group into each target's own records atomically."},
					"targets": map[string]any{
						"type":     "array",
						"minItems": 1,
						"maxItems": 1000,
						"items": map[string]any{
							"type":     "object",
							"required": []string{"zone"},
							"properties": map[string]any{
								"zone": map[string]any{"type": "string", "description": "Complete primary DNS zone name."},
								"view": map[string]any{"type": []string{"string", "null"}, "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Optional named view identifier (omit or null for default view)."},
							},
							"additionalProperties": false,
						},
					},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Detach record group",
				ReadOnlyHint:    false,
				DestructiveHint: false,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		minRole:           auth.Editor,
		minGroupRole:      auth.GroupViewer,
		acmeAllowed:       false,
		requiresZone:      true,
		requiresGroupBind: true,
		write:             true,
		run:               (*Server).toolDetachRecordGroup,
	},
	{
		def: Tool{
			Name:        "get_group_history",
			Description: "Read the change history of a reusable record group from newest to oldest, with optional owner name, type, and pagination filters.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"name"},
				"properties": map[string]any{
					"name":        map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Record group identifier."},
					"record_name": map[string]any{"type": "string", "description": "Optional relative owner name filter (@ for apex)."},
					"type":        map[string]any{"type": "string", "description": "Optional uppercase record type filter."},
					"cursor":      map[string]any{"type": "string", "description": "Opaque pagination cursor."},
					"limit":       map[string]any{"type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum number of batches to return (default 100)."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Get record group history",
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		minGroupRole: auth.GroupViewer,
		acmeAllowed:  false,
		requiresZone: false,
		run:          (*Server).toolGetGroupHistory,
	},
	{
		def: Tool{
			Name:        "restore_group",
			Description: "Restore a record set, batch, or whole record group to an earlier state from history. Requires group editor, group_admin, tenant_admin, or global administrator permission and content_version unless dry_run is true.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"name", "scope", "batch"},
				"properties": map[string]any{
					"name":        map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Record group identifier."},
					"scope":       map[string]any{"type": "string", "enum": []string{"rrset", "batch", "instant"}},
					"batch":       map[string]any{"type": "string", "description": "History batch ID to restore from."},
					"record_name": map[string]any{"type": "string", "description": "Relative owner name (required when scope is rrset)."},
					"type":        map[string]any{"type": "string", "description": "Uppercase record type (required when scope is rrset)."},
					"value":       map[string]any{"type": "string", "enum": []string{"before", "after"}, "description": "Whether to restore values before or after the batch (optional for rrset/batch; default before)."},
					"version":     map[string]any{"type": "string", "description": "Current content_version of the record group (required when dry_run is false)."},
					"dry_run":     map[string]any{"type": "boolean", "description": "When true, preview the restoration without writing."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Restore record group",
				ReadOnlyHint:    false,
				DestructiveHint: false,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		minGroupRole: auth.GroupEditor,
		acmeAllowed:  false,
		requiresZone: false,
		write:        true,
		run:          (*Server).toolRestoreGroup,
	},
	// --- Private key management tools (F20, specs/020, D-0071) -----------------------------------------
	{
		def: Tool{
			Name:        "list_dnssec_keys",
			Description: "List public DNSSEC key metadata (key_tag, algorithm, role, ds_state, DS records, DNSKEY, private_status) across visible zones. Never returns private keys.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"zone":   map[string]any{"type": "string", "description": "Optional exact DNS zone name filter."},
					"cursor": map[string]any{"type": "string", "description": "Opaque pagination cursor."},
					"limit":  map[string]any{"type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum number of keys to return (default 100)."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "List DNSSEC keys",
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		minRole:      auth.Viewer,
		requiresZone: true,
		keyPolicy:    keyPolicyRead,
		run:          (*Server).toolListDNSSECKeys,
	},
	{
		def: Tool{
			Name:        "manage_dnssec",
			Description: "Execute a DNSSEC lifecycle action on a primary zone (enable, confirm-ds, roll-key, cancel, disable, confirm-ds-removed, set-denial). Requires manage_keys token capability, optimistic version, and confirm_target matching the zone name.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone", "action", "version", "confirm_target"},
				"properties": map[string]any{
					"zone":           map[string]any{"type": "string", "description": "Complete primary DNS zone name."},
					"action":         map[string]any{"type": "string", "enum": []string{"enable", "confirm-ds", "roll-key", "cancel", "disable", "confirm-ds-removed", "set-denial"}},
					"version":        map[string]any{"type": "string", "description": "Current DNSSEC state version read from get_dnssec."},
					"confirm_target": map[string]any{"type": "string", "description": "Explicit confirmation matching the exact zone name."},
					"denial":         map[string]any{"type": "string", "enum": []string{"nsec3", "nsec"}, "description": "Authenticated denial mode (enable or set-denial only)."},
					"algorithm":      map[string]any{"type": "integer", "enum": []int{8, 10, 13, 14, 15, 16}, "description": "DNSSEC algorithm number (enable or roll-key only)."},
					"key_bits":       map[string]any{"type": "integer", "enum": []int{2048, 3072, 4096}, "description": "RSA key size in bits for algorithms 8 or 10 (enable or roll-key only)."},
					"ds_ttl":         map[string]any{"type": "integer", "minimum": 1, "maximum": 2592000, "description": "DS TTL at registrar in seconds (confirm-ds or confirm-ds-removed only)."},
					"lost_private":   map[string]any{"type": "boolean", "description": "Acknowledge permanently lost private key during recovery (confirm-ds or confirm-ds-removed only)."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Manage DNSSEC lifecycle",
				ReadOnlyHint:    false,
				DestructiveHint: true,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		minRole:              auth.ZoneAdmin,
		requiresZone:         true,
		requiresDNSSECManage: true,
		keyPolicy:            keyPolicyLifecycle,
		write:                true,
		run:                  (*Server).toolManageDNSSEC,
	},
	{
		def: Tool{
			Name:        "import_dnssec_key",
			Description: "Import an existing DNSSEC private key (PEM PKCS#8/encrypted PKCS#8/SEC1/PKCS#1 or BIND v1.3) into a primary zone for initial migration or rollover. Requires manage_keys token capability and confirm_target matching the zone name.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone", "private_key", "version", "confirm_target"},
				"properties": map[string]any{
					"zone":                 map[string]any{"type": "string", "description": "Complete primary DNS zone name."},
					"private_key":          map[string]any{"type": "string", "minLength": 1, "maxLength": 65536, "description": "Private key payload in PEM or BIND v1.3 format."},
					"public_key":           map[string]any{"type": []string{"string", "null"}, "maxLength": 8192, "description": "Optional BIND .key record or DNSKEY RDATA to cross-check."},
					"passphrase":           map[string]any{"type": []string{"string", "null"}, "maxLength": 1024, "description": "Optional passphrase for encrypted PKCS#8 PEM."},
					"algorithm":            map[string]any{"type": []string{"integer", "null"}, "enum": []any{8, 10, 13, 14, 15, 16, nil}, "description": "Explicit DNSSEC algorithm (required as 8 or 10 for RSA PEM keys)."},
					"mode":                 map[string]any{"type": "string", "enum": []string{"import", "roll_import"}, "description": "Import mode: import (initial migration, default) or roll_import (incoming rollover key)."},
					"ds_already_published": map[string]any{"type": "boolean", "description": "With mode=import, mark DS as already published at registrar to enter active state directly."},
					"denial":               map[string]any{"type": "string", "enum": []string{"nsec3", "nsec"}, "description": "Authenticated denial mode for mode=import (default nsec3)."},
					"version":              map[string]any{"type": "string", "description": "Current DNSSEC state version read from get_dnssec."},
					"confirm_target":       map[string]any{"type": "string", "description": "Explicit confirmation matching the exact zone name."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Import DNSSEC private key",
				ReadOnlyHint:    false,
				DestructiveHint: true,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		minRole:              auth.ZoneAdmin,
		requiresZone:         true,
		requiresDNSSECManage: true,
		keyPolicy:            keyPolicyLifecycle,
		write:                true,
		run:                  (*Server).toolImportDNSSECKey,
	},
	{
		def: Tool{
			Name:        "export_dnssec_key",
			Description: "Export a DNSSEC private key in encrypted PKCS#8 PEM (default), unencrypted PKCS#8 PEM, or BIND v1.3 format. Requires mcp.key_management=full, export_private_keys token capability, and confirm_target matching the zone name.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone", "key_id", "confirm_target"},
				"properties": map[string]any{
					"zone":           map[string]any{"type": "string", "description": "Complete DNS zone name."},
					"key_id":         map[string]any{"type": "string", "description": "DNSSEC key ID from get_dnssec or list_dnssec_keys."},
					"format":         map[string]any{"type": "string", "enum": []string{"pkcs8_encrypted_pem", "pkcs8_pem", "bind_private"}, "description": "Export format (default pkcs8_encrypted_pem)."},
					"passphrase":     map[string]any{"type": []string{"string", "null"}, "maxLength": 1024, "description": "Passphrase (>= 12 chars), required when format is pkcs8_encrypted_pem."},
					"confirm_target": map[string]any{"type": "string", "description": "Explicit confirmation matching the exact zone name."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Export DNSSEC private key",
				ReadOnlyHint:    true,
				DestructiveHint: true,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		minRole:              auth.ZoneAdmin,
		requiresZone:         true,
		requiresDNSSECManage: true,
		keyPolicy:            keyPolicyExport,
		noCache:              true,
		run:                  (*Server).toolExportDNSSECKey,
	},
	{
		def: Tool{
			Name:        "list_tsig_keys",
			Description: "List TSIG key metadata across zones where the token has TSIG access (or a specific zone). Never returns secrets.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"zone":   map[string]any{"type": "string", "description": "Optional exact DNS zone name filter."},
					"cursor": map[string]any{"type": "string", "description": "Opaque pagination cursor."},
					"limit":  map[string]any{"type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum number of TSIG keys to return (default 100)."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "List TSIG keys",
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		minRole:          auth.Editor,
		requiresZone:     true,
		requiresTSIGRead: true,
		keyPolicy:        keyPolicyRead,
		run:              (*Server).toolListTSIGKeys,
	},
	{
		def: Tool{
			Name:        "create_tsig_key",
			Description: "Create a new TSIG key with a randomly generated cryptographic secret. Requires manage_keys token capability and confirm_target matching the zone name.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone", "name", "algorithm", "confirm_target"},
				"properties": map[string]any{
					"zone":           map[string]any{"type": "string", "description": "Complete DNS zone name."},
					"name":           map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "description": "DNS label of the TSIG key."},
					"algorithm":      map[string]any{"type": "string", "enum": []string{"hmac-sha256", "hmac-sha512"}},
					"acme_only":      map[string]any{"type": "boolean", "description": "Restrict key to ACME DNS-01 _acme-challenge TXT updates (default false)."},
					"acme_name":      map[string]any{"type": []string{"string", "null"}, "description": "Optional ACME domain restriction inside the zone (requires acme_only=true)."},
					"rules":          map[string]any{"type": []string{"array", "null"}, "maxItems": 64, "description": "Optional granular DNS UPDATE rules (mutually exclusive with acme_only=true)."},
					"expires_at":     map[string]any{"type": []string{"string", "null"}, "description": "Optional UTC RFC 3339 expiration timestamp."},
					"confirm_target": map[string]any{"type": "string", "description": "Explicit confirmation matching the exact zone name."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Create TSIG key",
				ReadOnlyHint:    false,
				DestructiveHint: true,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		minRole:            auth.Editor,
		requiresZone:       true,
		requiresTSIGManage: true,
		keyPolicy:          keyPolicyLifecycle,
		write:              true,
		noCache:            true,
		run:                (*Server).toolCreateTSIGKey,
	},
	{
		def: Tool{
			Name:        "import_tsig_key",
			Description: "Import an existing TSIG key from a Base64 secret (with name and algorithm) or a BIND key stanza (bind_conf), enforcing RFC 8945 minimum secret sizes. Requires manage_keys token capability and confirm_target matching the zone name.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone", "confirm_target"},
				"properties": map[string]any{
					"zone":           map[string]any{"type": "string", "description": "Complete DNS zone name."},
					"name":           map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "description": "Key DNS label (required with secret; optional cross-check with bind_conf)."},
					"algorithm":      map[string]any{"type": "string", "enum": []string{"hmac-sha256", "hmac-sha512"}, "description": "TSIG algorithm (required with secret; optional cross-check with bind_conf)."},
					"secret":         map[string]any{"type": []string{"string", "null"}, "maxLength": 2048, "description": "Base64 TSIG secret (mutually exclusive with bind_conf)."},
					"bind_conf":      map[string]any{"type": []string{"string", "null"}, "maxLength": 8192, "description": "BIND key configuration stanza (mutually exclusive with secret)."},
					"acme_only":      map[string]any{"type": "boolean", "description": "Restrict key to ACME DNS-01 updates (default false)."},
					"acme_name":      map[string]any{"type": []string{"string", "null"}, "description": "Optional ACME domain restriction inside the zone."},
					"rules":          map[string]any{"type": []string{"array", "null"}, "maxItems": 64, "description": "Optional granular DNS UPDATE rules."},
					"expires_at":     map[string]any{"type": []string{"string", "null"}, "description": "Optional UTC RFC 3339 expiration timestamp."},
					"confirm_target": map[string]any{"type": "string", "description": "Explicit confirmation matching the exact zone name."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Import TSIG key",
				ReadOnlyHint:    false,
				DestructiveHint: true,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		minRole:            auth.Editor,
		requiresZone:       true,
		requiresTSIGManage: true,
		keyPolicy:          keyPolicyLifecycle,
		write:              true,
		noCache:            true,
		run:                (*Server).toolImportTSIGKey,
	},
	{
		def: Tool{
			Name:        "update_tsig_key",
			Description: "Update scope (acme_only, acme_name, rules) and expiration of an existing TSIG key with optimistic version checking and immediate cache refresh. Requires manage_keys token capability and confirm_target matching key_id.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone", "key_id", "version", "acme_only", "confirm_target"},
				"properties": map[string]any{
					"zone":           map[string]any{"type": "string", "description": "Complete DNS zone name."},
					"key_id":         map[string]any{"type": "string", "description": "TSIG key ID."},
					"version":        map[string]any{"type": "string", "description": "Current version read from list_tsig_keys."},
					"acme_only":      map[string]any{"type": "boolean"},
					"acme_name":      map[string]any{"type": []string{"string", "null"}},
					"rules":          map[string]any{"type": []string{"array", "null"}, "maxItems": 64},
					"expires_at":     map[string]any{"type": []string{"string", "null"}},
					"confirm_target": map[string]any{"type": "string", "description": "Explicit confirmation matching key_id."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Update TSIG key scope",
				ReadOnlyHint:    false,
				DestructiveHint: true,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		minRole:            auth.Editor,
		requiresZone:       true,
		requiresTSIGManage: true,
		keyPolicy:          keyPolicyLifecycle,
		write:              true,
		run:                (*Server).toolUpdateTSIGKey,
	},
	{
		def: Tool{
			Name:        "rotate_tsig_key",
			Description: "Atomically rotate a TSIG key secret (generating a fresh random secret or importing secret/bind_conf) and refresh in-memory TSIG caches. Requires manage_keys token capability and confirm_target matching key_id.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone", "key_id", "version", "confirm_target"},
				"properties": map[string]any{
					"zone":           map[string]any{"type": "string", "description": "Complete DNS zone name."},
					"key_id":         map[string]any{"type": "string", "description": "TSIG key ID."},
					"version":        map[string]any{"type": "string", "description": "Current version read from list_tsig_keys."},
					"secret":         map[string]any{"type": []string{"string", "null"}, "maxLength": 2048, "description": "Optional Base64 secret to import (omit or null to generate a random secret)."},
					"bind_conf":      map[string]any{"type": []string{"string", "null"}, "maxLength": 8192, "description": "Optional BIND key stanza to import (mutually exclusive with secret)."},
					"confirm_target": map[string]any{"type": "string", "description": "Explicit confirmation matching key_id."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Rotate TSIG key secret",
				ReadOnlyHint:    false,
				DestructiveHint: true,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		minRole:            auth.Editor,
		requiresZone:       true,
		requiresTSIGManage: true,
		keyPolicy:          keyPolicyLifecycle,
		write:              true,
		noCache:            true,
		run:                (*Server).toolRotateTSIGKey,
	},
	{
		def: Tool{
			Name:        "delete_tsig_key",
			Description: "Revoke and permanently delete a TSIG key with optimistic version checking. Requires manage_keys token capability and confirm_target matching key_id.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone", "key_id", "version", "confirm_target"},
				"properties": map[string]any{
					"zone":           map[string]any{"type": "string", "description": "Complete DNS zone name."},
					"key_id":         map[string]any{"type": "string", "description": "TSIG key ID to delete."},
					"version":        map[string]any{"type": "string", "description": "Current version read from list_tsig_keys."},
					"confirm_target": map[string]any{"type": "string", "description": "Explicit confirmation matching key_id."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Delete TSIG key",
				ReadOnlyHint:    false,
				DestructiveHint: true,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		minRole:            auth.Editor,
		requiresZone:       true,
		requiresTSIGManage: true,
		keyPolicy:          keyPolicyLifecycle,
		write:              true,
		run:                (*Server).toolDeleteTSIGKey,
	},
	{
		def: Tool{
			Name:        "export_tsig_key",
			Description: "Export a TSIG key secret in base64 or BIND configuration (bind_conf) format. Requires mcp.key_management=full, export_private_keys token capability, and confirm_target matching key_id.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone", "key_id", "confirm_target"},
				"properties": map[string]any{
					"zone":           map[string]any{"type": "string", "description": "Complete DNS zone name."},
					"key_id":         map[string]any{"type": "string", "description": "TSIG key ID to export."},
					"format":         map[string]any{"type": "string", "enum": []string{"base64", "bind_conf"}, "description": "Export format (default base64)."},
					"confirm_target": map[string]any{"type": "string", "description": "Explicit confirmation matching key_id."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Export TSIG key secret",
				ReadOnlyHint:    true,
				DestructiveHint: true,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		minRole:            auth.Editor,
		requiresZone:       true,
		requiresTSIGManage: true,
		keyPolicy:          keyPolicyExport,
		noCache:            true,
		run:                (*Server).toolExportTSIGKey,
	},
	{
		def: Tool{
			Name:        "get_tls_status",
			Description: "Inspect this server's active TLS certificate, public chain, SHA-256 fingerprint, pending CSR, and ACME account status. Requires an unrestricted global administrator token.",
			InputSchema: map[string]any{
				"type":                 "object",
				"properties":           map[string]any{},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Get server TLS status",
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		minRole:     auth.Administrator,
		globalAdmin: true,
		keyPolicy:   keyPolicyRead,
		run:         (*Server).toolGetTLSStatus,
	},
	{
		def: Tool{
			Name:        "install_tls_certificate",
			Description: "Install a managed TLS certificate chain and private key PEM (or complete the server's pending CSR) with zero-drop hot-reload. Requires an unrestricted global administrator token with manage_keys=true and confirm_target=\"tls\".",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"cert_pem", "confirm_target"},
				"properties": map[string]any{
					"cert_pem":       map[string]any{"type": "string", "minLength": 1, "maxLength": 524288, "description": "Leaf certificate PEM followed by intermediate CA certificates."},
					"key_pem":        map[string]any{"type": []string{"string", "null"}, "maxLength": 65536, "description": "Private key PEM (omit or set complete_csr=true to match pending CSR key)."},
					"passphrase":     map[string]any{"type": []string{"string", "null"}, "maxLength": 1024, "description": "Optional passphrase for encrypted PKCS#8 private key PEM."},
					"complete_csr":   map[string]any{"type": "boolean", "description": "Complete the pending CSR using cert_pem."},
					"allow_expired":  map[string]any{"type": "boolean", "description": "Allow installing an already-expired certificate."},
					"confirm_target": map[string]any{"type": "string", "description": "Explicit confirmation, must equal \"tls\"."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Install managed TLS certificate",
				ReadOnlyHint:    false,
				DestructiveHint: true,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		minRole:     auth.Administrator,
		globalAdmin: true,
		keyPolicy:   keyPolicyLifecycle,
		write:       true,
		run:         (*Server).toolInstallTLSCertificate,
	},
	{
		def: Tool{
			Name:        "generate_tls_csr",
			Description: "Generate a local TLS private key sealed under master.key and return a PKCS#10 CSR PEM. Requires an unrestricted global administrator token with manage_keys=true and confirm_target=\"tls\".",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"confirm_target"},
				"properties": map[string]any{
					"common_name":    map[string]any{"type": []string{"string", "null"}, "maxLength": 255},
					"sans":           map[string]any{"type": []string{"array", "null"}, "maxItems": 100, "items": map[string]any{"type": "string"}},
					"key_algorithm":  map[string]any{"type": "string", "enum": []string{"ecdsa-p256", "ecdsa-p384", "ed25519", "rsa-2048", "rsa-3072", "rsa-4096"}},
					"confirm_target": map[string]any{"type": "string", "description": "Explicit confirmation, must equal \"tls\"."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Generate TLS CSR",
				ReadOnlyHint:    false,
				DestructiveHint: true,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		minRole:     auth.Administrator,
		globalAdmin: true,
		keyPolicy:   keyPolicyLifecycle,
		write:       true,
		run:         (*Server).toolGenerateTLSCSR,
	},
	{
		def: Tool{
			Name:        "export_tls_key",
			Description: "Export the server TLS certificate private key (target=\"tls\") or ACME account private key (target=\"acme\"). Requires mcp.key_management=full, unrestricted global administrator token with export_private_keys=true, and confirm_target matching target.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"target", "confirm_target"},
				"properties": map[string]any{
					"target":         map[string]any{"type": "string", "enum": []string{"tls", "acme"}},
					"format":         map[string]any{"type": "string", "enum": []string{"pkcs8_encrypted_pem", "pkcs8_pem"}, "description": "Export format (default pkcs8_encrypted_pem)."},
					"passphrase":     map[string]any{"type": []string{"string", "null"}, "maxLength": 1024, "description": "Passphrase (>= 12 chars), required when format is pkcs8_encrypted_pem."},
					"confirm_target": map[string]any{"type": "string", "description": "Explicit confirmation matching target (\"tls\" or \"acme\")."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Export server TLS or ACME key",
				ReadOnlyHint:    true,
				DestructiveHint: true,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		minRole:     auth.Administrator,
		globalAdmin: true,
		keyPolicy:   keyPolicyExport,
		noCache:     true,
		run:         (*Server).toolExportTLSKey,
	},
	{
		def: Tool{
			Name:        "renew_acme_certificate",
			Description: "Trigger immediate ACME certificate issuance or renewal. Requires an unrestricted global administrator token with manage_keys=true and confirm_target=\"acme\".",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"confirm_target"},
				"properties": map[string]any{
					"confirm_target": map[string]any{"type": "string", "description": "Explicit confirmation, must equal \"acme\"."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Renew ACME certificate",
				ReadOnlyHint:    false,
				DestructiveHint: true,
				IdempotentHint:  false,
				OpenWorldHint:   true,
			},
		},
		minRole:     auth.Administrator,
		globalAdmin: true,
		keyPolicy:   keyPolicyLifecycle,
		write:       true,
		run:         (*Server).toolRenewACMECertificate,
	},
	{
		def: Tool{
			Name:        "roll_acme_account_key",
			Description: "Rotate the ACME account private key via RFC 8555 keyChange. Requires an unrestricted global administrator token with manage_keys=true and confirm_target=\"acme\".",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"confirm_target"},
				"properties": map[string]any{
					"confirm_target": map[string]any{"type": "string", "description": "Explicit confirmation, must equal \"acme\"."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Roll ACME account key",
				ReadOnlyHint:    false,
				DestructiveHint: true,
				IdempotentHint:  false,
				OpenWorldHint:   true,
			},
		},
		minRole:     auth.Administrator,
		globalAdmin: true,
		keyPolicy:   keyPolicyLifecycle,
		write:       true,
		run:         (*Server).toolRollACMEAccountKey,
	},
	{
		def: Tool{
			Name:        "get_system_keys_status",
			Description: "Inspect non-sensitive status and verifier fingerprints for master.key, backup.key, and sync.group_secret. Requires an unrestricted global administrator token.",
			InputSchema: map[string]any{
				"type":                 "object",
				"properties":           map[string]any{},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Get system keys status",
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		minRole:     auth.Administrator,
		globalAdmin: true,
		keyPolicy:   keyPolicyRead,
		run:         (*Server).toolGetSystemKeysStatus,
	},
	{
		def: Tool{
			Name:        "generate_secret",
			Description: "Generate a cryptographically random 32-byte operational secret returned once in hex and base64. Requires an unrestricted global administrator token with manage_keys=true and confirm_target=\"system\".",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"confirm_target"},
				"properties": map[string]any{
					"confirm_target": map[string]any{"type": "string", "description": "Explicit confirmation, must equal \"system\"."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Generate operational secret",
				ReadOnlyHint:    true,
				DestructiveHint: true,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		minRole:     auth.Administrator,
		globalAdmin: true,
		keyPolicy:   keyPolicyLifecycle,
		noCache:     true,
		run:         (*Server).toolGenerateSecret,
	},
	{
		def: Tool{
			Name:        "rotate_master_key",
			Description: "Atomically rotate this server's local master.key and re-encrypt all stored database and local TLS secrets. Requires an unrestricted global administrator token with manage_keys=true and confirm_target=\"master.key\".",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"confirm_target"},
				"properties": map[string]any{
					"new_key":        map[string]any{"type": []string{"string", "null"}, "minLength": 64, "maxLength": 64, "description": "Optional 64-hex-digit replacement master key; omit or null to generate randomly."},
					"force":          map[string]any{"type": "boolean", "description": "Proceed even if no recent backup (within 24 hours) is found."},
					"confirm_target": map[string]any{"type": "string", "description": "Explicit confirmation, must equal \"master.key\"."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Rotate local master key",
				ReadOnlyHint:    false,
				DestructiveHint: true,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		minRole:     auth.Administrator,
		globalAdmin: true,
		keyPolicy:   keyPolicyLifecycle,
		write:       true,
		run:         (*Server).toolRotateMasterKey,
	},
	{
		def: Tool{
			Name:        "list_generate_rules",
			Description: "List own and active inherited paired $GENERATE rules and operational warnings for a zone or named view (sanitizing out-of-scope source zones per D-0067).",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone"},
				"properties": map[string]any{
					"zone": map[string]any{"type": "string", "description": "Complete DNS zone name, such as 0.2.192.in-addr.arpa or example.com."},
					"view": map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Optional named view identifier (omit for the default view)."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "List $GENERATE rules",
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		minRole:      auth.Viewer,
		acmeAllowed:  false,
		requiresZone: true,
		run:          (*Server).toolListGenerateRules,
	},
	{
		def: Tool{
			Name:        "create_generate_rule",
			Description: "Create or dry-run a dynamic $GENERATE rule (BIND syntax via directive or structured range/cidr mode) with optional bidirectional linked_pair synthesis. Requires Editor access plus manage_generate (and on the paired zone/view when linked_pair is true).",
			InputSchema: map[string]any{
				"type":                 "object",
				"required":             []string{"zone"},
				"properties":           generateRuleToolProperties(true, false),
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Create $GENERATE rule",
				ReadOnlyHint:    false,
				DestructiveHint: false,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		minRole:                auth.Editor,
		acmeAllowed:            false,
		requiresZone:           true,
		requiresGenerateManage: true,
		write:                  true,
		run:                    (*Server).toolCreateGenerateRule,
	},
	{
		def: Tool{
			Name:        "update_generate_rule",
			Description: "Update an existing own $GENERATE rule on a zone or named view with optimistic version checking. Requires Editor access plus manage_generate (and on the paired zone/view when linked_pair is true).",
			InputSchema: map[string]any{
				"type":                 "object",
				"required":             []string{"zone", "id", "version"},
				"properties":           generateRuleToolProperties(false, true),
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Update $GENERATE rule",
				ReadOnlyHint:    false,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		minRole:                auth.Editor,
		acmeAllowed:            false,
		requiresZone:           true,
		requiresGenerateManage: true,
		write:                  true,
		run:                    (*Server).toolUpdateGenerateRule,
	},
	{
		def: Tool{
			Name:        "delete_generate_rule",
			Description: "Delete an existing own $GENERATE rule from a zone or named view and recompile owning and paired snapshots. Requires Editor access plus manage_generate, and confirm_zone matching the exact zone name; optional version enforces optimistic concurrency.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone", "id", "confirm_zone"},
				"properties": map[string]any{
					"zone":         map[string]any{"type": "string", "description": "Complete DNS zone name."},
					"id":           map[string]any{"type": "string", "minLength": 1, "maxLength": 64, "pattern": "^[0-9A-Za-z_-]+$", "description": "Identifier of the own $GENERATE rule to delete."},
					"confirm_zone": map[string]any{"type": "string", "description": "Must match the exact zone name to confirm deletion."},
					"view":         map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Optional named view identifier (omit for the default view)."},
					"version":      map[string]any{"type": "string", "minLength": 1, "maxLength": 64, "description": "Optional version read from list_generate_rules for optimistic concurrency."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Delete $GENERATE rule",
				ReadOnlyHint:    false,
				DestructiveHint: true,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		minRole:                auth.Editor,
		acmeAllowed:            false,
		requiresZone:           true,
		requiresGenerateManage: true,
		write:                  true,
		run:                    (*Server).toolDeleteGenerateRule,
	},
	{
		def: Tool{
			Name:        "preview_generate_rule",
			Description: "Simulate authoritative lookup precedence for a qname or IP against the served snapshot (and optional unsaved candidate rule), showing explicit vs $GENERATE vs Auto-PTR vs wildcard vs ENT vs NXDOMAIN, override status, cross-zone suppression, and paired preview.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone"},
				"properties": map[string]any{
					"zone":      map[string]any{"type": "string", "description": "Complete DNS zone name."},
					"view":      map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Optional named view identifier (omit for the default view)."},
					"qname":     map[string]any{"type": []string{"string", "null"}, "description": "Query name relative to the zone, @, or FQDN inside the zone."},
					"ip":        map[string]any{"type": []string{"string", "null"}, "description": "IPv4 or IPv6 address to test against reverse or forward rules."},
					"type":      map[string]any{"type": []string{"string", "null"}, "description": "Optional DNS record type (default PTR in reverse zones, A/AAAA for IP in forward zones, or ANY)."},
					"candidate": map[string]any{"type": "object", "description": "Optional unsaved $GENERATE rule candidate to evaluate transiently.", "properties": generateRuleToolProperties(false, false), "additionalProperties": false},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Preview $GENERATE lookup",
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		minRole:      auth.Viewer,
		acmeAllowed:  false,
		requiresZone: true,
		run:          (*Server).toolPreviewGenerateRule,
	},
	{
		def: Tool{
			Name:        "get_domain_tree",
			Description: "Navigate the hierarchical Domain Tree on demand: omit zone and group for the root (TLDs, visible zones with nested subzones, and visible record groups), specify zone to lazily expand views and host branches, or specify group to inspect its records and caller-visible linked zones.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"zone":              map[string]any{"type": "string", "description": "Optional complete DNS zone name to expand (mutually exclusive with group)."},
					"group":             map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Optional Record Group name to expand (mutually exclusive with zone)."},
					"view":              map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^(@default|[a-z0-9][a-z0-9_-]*)$", "description": "Optional view selector (@default or named view) when expanding a zone."},
					"prefix":            map[string]any{"type": "string", "minLength": 1, "maxLength": 1010, "description": "Optional relative subdomain path to expand from within a zone (@ for apex only)."},
					"depth":             map[string]any{"type": "integer", "minimum": 1, "maximum": 4, "description": "Number of relative label levels to expand within a zone (1 to 4, default 1)."},
					"include_inherited": map[string]any{"type": "boolean", "description": "When expanding a zone, include records inherited from visible record groups and templates (default true)."},
					"include_disabled":  map[string]any{"type": "boolean", "description": "Include administratively disabled zones, groups, and records (default true)."},
					"limit":             map[string]any{"type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum child nodes (zone) or records (group) per page (default 100)."},
					"cursor":            map[string]any{"type": "string", "description": "Opaque pagination cursor returned by a previous zone or group tree call."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Get domain tree",
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		minRole:      auth.Viewer,
		acmeAllowed:  false,
		requiresZone: false,
		run:          (*Server).toolGetDomainTree,
	},
	{
		def: Tool{
			Name:        "search_records",
			Description: "Search records across all zones, views, Record Groups, and O(1) $GENERATE rules visible to the token using exact, substring, wildcard, or linear RE2 regex matching (2s timeout, max 5000 results). Out-of-scope zone or view filters return an empty list without revealing existence.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"q"},
				"properties": map[string]any{
					"q":                map[string]any{"type": "string", "minLength": 1, "maxLength": 255, "description": "Search query (1-255 characters). In auto mode, /pattern/ selects RE2 regex and */? selects wildcard."},
					"match":            map[string]any{"type": "string", "enum": []string{"auto", "exact", "substring", "wildcard", "regex"}, "description": "Matching mode (default auto)."},
					"scope":            map[string]any{"type": "string", "enum": []string{"name", "value", "both"}, "description": "Fields evaluated: name (default), value, or both."},
					"type":             map[string]any{"type": "string", "description": "Optional uppercase DNS record type filter."},
					"zone":             map[string]any{"type": "string", "description": "Optional zone name filter."},
					"view":             map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^(@default|[a-z0-9][a-z0-9_-]*)$", "description": "Optional view filter (@default or named view)."},
					"source":           map[string]any{"type": "string", "enum": []string{"all", "direct", "group", "generate"}, "description": "Optional record origin filter (default all)."},
					"include_disabled": map[string]any{"type": "boolean", "description": "Include administratively disabled zones, groups, and records (default true)."},
					"page":             map[string]any{"type": "integer", "minimum": 1, "maximum": 1000000, "description": "1-based page number (mutually exclusive with cursor)."},
					"per_page":         map[string]any{"type": "integer", "minimum": 1, "maximum": 500, "description": "Results per page (1-500, default 50)."},
					"limit":            map[string]any{"type": "integer", "minimum": 1, "maximum": 500, "description": "Maximum results per page (1-500, default 50)."},
					"cursor":           map[string]any{"type": "string", "description": "Opaque pagination cursor (mutually exclusive with page)."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{
				Title:           "Search records globally",
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		minRole:      auth.Viewer,
		acmeAllowed:  false,
		requiresZone: false,
		run:          (*Server).toolSearchRecords,
	},

	// F23 Zone and record automatic TLS certificates (11 tools).
	{
		def: Tool{
			Name:        "list_zone_certificates",
			Description: "List TLS certificates for one zone or across all visible zones, including status, SANs, validity, and SHA-256 hashes (no private key material).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"zone":     map[string]any{"type": "string", "description": "Optional DNS zone name to filter certificates."},
					"status":   map[string]any{"type": "string", "description": "Optional status filter (active, waiting_delegation, issuing, renewing, caa_blocked, error, disabled, paused_record_deleted)."},
					"page":     map[string]any{"type": "integer", "minimum": 1, "maximum": 1000000, "description": "1-based page number (mutually exclusive with cursor)."},
					"per_page": map[string]any{"oneOf": []any{map[string]any{"type": "integer", "minimum": 1, "maximum": 1000}, map[string]any{"const": "all"}}, "description": "Items per page (1-1000) or \"all\"."},
					"cursor":   map[string]any{"type": "string", "description": "Opaque pagination cursor."},
					"limit":    map[string]any{"oneOf": []any{map[string]any{"type": "integer", "minimum": 1, "maximum": 1000}, map[string]any{"const": "all"}}, "description": "Maximum items to return (1-1000) or \"all\"."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{Title: "List zone certificates", ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: false},
		},
		minRole:              auth.Viewer,
		zoneCertRulesAllowed: true,
		requiresZone:         true,
		run:                  (*Server).toolListZoneCertificates,
	},
	{
		def: Tool{
			Name:        "get_zone_certificate",
			Description: "Inspect metadata, status, SANs, SHA-256 hashes, ARI window, and ETag of a zone or record certificate (no private key material).",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone"},
				"properties": map[string]any{
					"zone":    map[string]any{"type": "string", "description": "Complete DNS zone name."},
					"cert_id": map[string]any{"type": "string", "description": "Certificate identifier (\"default\" for the primary zone certificate, or record FQDN)."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{Title: "Get zone certificate", ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: false},
		},
		minRole:              auth.Viewer,
		zoneCertRulesAllowed: true,
		requiresZone:         true,
		run:                  (*Server).toolGetZoneCertificate,
	},
	{
		def: Tool{
			Name:        "configure_zone_certificate",
			Description: "Configure automatic or manual TLS certificate settings for a zone (default) or record certificate.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone"},
				"properties": map[string]any{
					"zone":             map[string]any{"type": "string", "description": "Complete DNS zone name."},
					"cert_id":          map[string]any{"type": "string", "description": "Certificate identifier (default \"default\")."},
					"enabled":          map[string]any{"type": "boolean", "description": "Enable or disable automatic ACME issuance and renewal."},
					"dns01_enabled":    map[string]any{"type": "boolean", "description": "Authorize per-record DNS-01 certificate self-service for editors in this zone (default cert only)."},
					"profile":          map[string]any{"type": "string", "description": "ACME provider profile name."},
					"acme_profile":     map[string]any{"type": "string", "description": "Optional ACME CA profile name (e.g. classic, tlsserver, shortlived)."},
					"include_apex":     map[string]any{"type": "boolean", "description": "Include the zone apex in SANs."},
					"include_wildcard": map[string]any{"type": "boolean", "description": "Include *.zone in SANs."},
					"extra_sans":       map[string]any{"type": []string{"array", "null"}, "items": map[string]any{"type": "string"}, "description": "Additional SANs within the zone."},
					"key_id":           map[string]any{"type": "string", "description": "Managed key identifier to bind."},
					"key_is_global":    map[string]any{"type": "boolean", "description": "Whether key_id references a global managed key (global administrator only)."},
					"key_algorithm":    map[string]any{"type": "string", "description": "Key algorithm for auto-generated or rotated keys."},
					"rotate_on_renew":  map[string]any{"type": "boolean", "description": "Whether to rotate the key pair on every renewal (default false)."},
					"version":          map[string]any{"type": "string", "description": "Optional optimistic concurrency version."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{Title: "Configure zone certificate", ReadOnlyHint: false, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: false},
		},
		minRole:                auth.Viewer,
		requiresZone:           true,
		requiresZoneCertManage: true,
		zoneCertRulesAllowed:   true,
		write:                  true,
		run:                    (*Server).toolConfigureZoneCertificate,
	},
	{
		def: Tool{
			Name:        "create_record_certificate",
			Description: "Create a dedicated TLS certificate scoped to a specific DNS record within a zone (ACME or manual).",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone", "record_name"},
				"properties": map[string]any{
					"zone":            map[string]any{"type": "string", "description": "Complete DNS zone name."},
					"record_name":     map[string]any{"type": "string", "description": "FQDN of the record within the zone (e.g. mail.example.com)."},
					"cert_id":         map[string]any{"type": "string", "description": "Optional certificate identifier (defaults to normalized record_name)."},
					"mode":            map[string]any{"type": "string", "enum": []string{"acme", "manual"}, "description": "Issuance mode (default acme)."},
					"enabled":         map[string]any{"type": "boolean", "description": "Enable automatic issuance (default true for acme)."},
					"profile":         map[string]any{"type": "string", "description": "ACME provider profile name."},
					"acme_profile":    map[string]any{"type": "string", "description": "Optional ACME CA profile name."},
					"extra_sans":      map[string]any{"type": []string{"array", "null"}, "items": map[string]any{"type": "string"}, "description": "Additional SANs within the zone."},
					"key_id":          map[string]any{"type": "string", "description": "Managed key identifier to bind."},
					"key_is_global":   map[string]any{"type": "boolean", "description": "Whether key_id references a global managed key."},
					"key_algorithm":   map[string]any{"type": "string", "description": "Key algorithm for auto-generated key."},
					"rotate_on_renew": map[string]any{"type": "boolean", "description": "Rotate key pair on renewal (default false)."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{Title: "Create record certificate", ReadOnlyHint: false, DestructiveHint: false, IdempotentHint: false, OpenWorldHint: false},
		},
		minRole:                auth.Viewer,
		requiresZone:           true,
		requiresZoneCertManage: true,
		zoneCertRulesAllowed:   true,
		write:                  true,
		run:                    (*Server).toolCreateRecordCertificate,
	},
	{
		def: Tool{
			Name:        "renew_zone_certificate",
			Description: "Trigger immediate ACME delegation check, issuance, or renewal for a zone or record certificate.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone"},
				"properties": map[string]any{
					"zone":    map[string]any{"type": "string", "description": "Complete DNS zone name."},
					"cert_id": map[string]any{"type": "string", "description": "Certificate identifier (default \"default\")."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{Title: "Renew zone certificate", ReadOnlyHint: false, DestructiveHint: false, IdempotentHint: false, OpenWorldHint: true},
		},
		minRole:                auth.Viewer,
		requiresZone:           true,
		requiresZoneCertManage: true,
		zoneCertRulesAllowed:   true,
		write:                  true,
		run:                    (*Server).toolRenewZoneCertificate,
	},
	{
		def: Tool{
			Name:        "revoke_zone_certificate",
			Description: "Revoke the active version of a zone or record certificate (with optional immediate re-issuance).",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone"},
				"properties": map[string]any{
					"zone":    map[string]any{"type": "string", "description": "Complete DNS zone name."},
					"cert_id": map[string]any{"type": "string", "description": "Certificate identifier (default \"default\")."},
					"reason":  map[string]any{"type": "string", "enum": []string{"unspecified", "keyCompromise", "affiliationChanged", "superseded", "cessationOfOperation"}, "description": "RFC 5280 revocation reason."},
					"reissue": map[string]any{"type": "boolean", "description": "Immediately re-issue a fresh certificate (forces key rotation on keyCompromise)."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{Title: "Revoke zone certificate", ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false, OpenWorldHint: true},
		},
		minRole:                auth.Viewer,
		requiresZone:           true,
		requiresZoneCertManage: true,
		zoneCertRulesAllowed:   true,
		write:                  true,
		run:                    (*Server).toolRevokeZoneCertificate,
	},
	{
		def: Tool{
			Name:        "upload_zone_certificate",
			Description: "Upload a manual TLS certificate (and optional chain and private key) for a zone or record certificate.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone", "cert_pem"},
				"properties": map[string]any{
					"zone":            map[string]any{"type": "string", "description": "Complete DNS zone name."},
					"cert_id":         map[string]any{"type": "string", "description": "Certificate identifier (default \"default\")."},
					"cert_pem":        map[string]any{"type": "string", "description": "Leaf certificate PEM (or fullchain PEM)."},
					"chain_pem":       map[string]any{"type": "string", "description": "Optional intermediate certificate chain PEM."},
					"private_key_pem": map[string]any{"type": "string", "description": "Optional private key PEM (omit to match an existing managed key in the vault)."},
					"passphrase":      map[string]any{"type": "string", "description": "Optional passphrase when private_key_pem is encrypted."},
					"key_id":          map[string]any{"type": "string", "description": "Optional managed key identifier to match or store the key under."},
					"key_is_global":   map[string]any{"type": "boolean", "description": "Whether key_id references a global managed key."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{Title: "Upload manual zone certificate", ReadOnlyHint: false, DestructiveHint: false, IdempotentHint: false, OpenWorldHint: false},
		},
		minRole:                auth.Viewer,
		requiresZone:           true,
		requiresZoneCertManage: true,
		zoneCertRulesAllowed:   true,
		write:                  true,
		run:                    (*Server).toolUploadZoneCertificate,
	},
	{
		def: Tool{
			Name:        "delete_zone_certificate",
			Description: "Delete a zone or record certificate configuration (retaining historical versions by default).",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone"},
				"properties": map[string]any{
					"zone":         map[string]any{"type": "string", "description": "Complete DNS zone name."},
					"cert_id":      map[string]any{"type": "string", "description": "Certificate identifier (default \"default\")."},
					"keep_history": map[string]any{"type": "boolean", "description": "Retain historical certificate versions until retention.certificates expires (default true)."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{Title: "Delete zone certificate", ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false, OpenWorldHint: false},
		},
		minRole:                auth.Viewer,
		requiresZone:           true,
		requiresZoneCertManage: true,
		zoneCertRulesAllowed:   true,
		write:                  true,
		run:                    (*Server).toolDeleteZoneCertificate,
	},
	{
		def: Tool{
			Name:        "download_zone_certificate_bundle",
			Description: "Download the complete active TLS certificate bundle (private_key, public_key, certificate, intermediate, fullchain, sha256sums, hashes, and etag). Private key is returned unencrypted PKCS#8 PEM by default unless keys.require_encrypted_export is true.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone"},
				"properties": map[string]any{
					"zone":       map[string]any{"type": "string", "description": "Complete DNS zone name."},
					"cert_id":    map[string]any{"type": "string", "description": "Certificate identifier (default \"default\")."},
					"pqc_format": map[string]any{"type": "string", "enum": []string{"seed", "expanded", "both"}, "description": "Optional PKCS#8 encoding for PQC keys (default seed)."},
					"encrypted":  map[string]any{"type": "boolean", "description": "Return PKCS#8 encrypted PEM instead of plaintext."},
					"passphrase": map[string]any{"type": "string", "description": "Passphrase (>= 12 chars) when encrypted is true or required by server policy."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{Title: "Download zone certificate bundle", ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: false},
		},
		minRole:                  auth.Viewer,
		requiresZone:             true,
		requiresZoneCertDownload: true,
		zoneCertPrivate:          true,
		zoneCertRulesAllowed:     true,
		noCache:                  true,
		run:                      (*Server).toolDownloadZoneCertificateBundle,
	},
	{
		def: Tool{
			Name:        "list_zone_certificate_history",
			Description: "List all retained versions (current and historical) of a zone or record certificate, newest first.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone"},
				"properties": map[string]any{
					"zone":     map[string]any{"type": "string", "description": "Complete DNS zone name."},
					"cert_id":  map[string]any{"type": "string", "description": "Certificate identifier (default \"default\")."},
					"page":     map[string]any{"type": "integer", "minimum": 1, "maximum": 1000000},
					"per_page": map[string]any{"oneOf": []any{map[string]any{"type": "integer", "minimum": 1, "maximum": 1000}, map[string]any{"const": "all"}}},
					"cursor":   map[string]any{"type": "string"},
					"limit":    map[string]any{"oneOf": []any{map[string]any{"type": "integer", "minimum": 1, "maximum": 1000}, map[string]any{"const": "all"}}},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{Title: "List zone certificate history", ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: false},
		},
		minRole:              auth.Viewer,
		zoneCertRulesAllowed: true,
		requiresZone:         true,
		run:                  (*Server).toolListZoneCertificateHistory,
	},
	{
		def: Tool{
			Name:        "get_zone_certificate_version",
			Description: "Retrieve a specific historical or active version of a zone or record certificate (and optionally its matching private key).",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"zone", "version"},
				"properties": map[string]any{
					"zone":            map[string]any{"type": "string", "description": "Complete DNS zone name."},
					"cert_id":         map[string]any{"type": "string", "description": "Certificate identifier (default \"default\")."},
					"version":         map[string]any{"type": "integer", "minimum": 1, "description": "Certificate version number."},
					"include_private": map[string]any{"type": "boolean", "description": "Include the matching private key PEM (requires download permission and mcp.zone_certificates_private_key = true)."},
					"pqc_format":      map[string]any{"type": "string", "enum": []string{"seed", "expanded", "both"}},
					"encrypted":       map[string]any{"type": "boolean"},
					"passphrase":      map[string]any{"type": "string"},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{Title: "Get zone certificate version", ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: false},
		},
		minRole:              auth.Viewer,
		zoneCertRulesAllowed: true,
		requiresZone:         true,
		run:                  (*Server).toolGetZoneCertificateVersion,
	},

	// F23 Managed asymmetric and Post-Quantum keys (9 tools).
	{
		def: Tool{
			Name:        "list_managed_keys",
			Description: "List managed asymmetric and post-quantum keys in a zone or across all visible zones and global scope (no private material).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"zone":     map[string]any{"type": "string", "description": "Optional DNS zone name to list zone-scoped keys."},
					"scope":    map[string]any{"type": "string", "enum": []string{"all", "zone", "global"}, "description": "Scope filter when zone is omitted (default all)."},
					"page":     map[string]any{"type": "integer", "minimum": 1, "maximum": 1000000},
					"per_page": map[string]any{"oneOf": []any{map[string]any{"type": "integer", "minimum": 1, "maximum": 1000}, map[string]any{"const": "all"}}},
					"cursor":   map[string]any{"type": "string"},
					"limit":    map[string]any{"oneOf": []any{map[string]any{"type": "integer", "minimum": 1, "maximum": 1000}, map[string]any{"const": "all"}}},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{Title: "List managed keys", ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: false},
		},
		minRole:              auth.Viewer,
		zoneCertRulesAllowed: true,
		requiresZone:         true,
		run:                  (*Server).toolListManagedKeys,
	},
	{
		def: Tool{
			Name:        "get_managed_key",
			Description: "Inspect metadata, public key SPKI PEM, bindings, and version history of a zone or global managed key.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"key_id"},
				"properties": map[string]any{
					"zone":   map[string]any{"type": "string", "description": "DNS zone name (omit for a global administrator managed key)."},
					"key_id": map[string]any{"type": "string", "description": "Managed key identifier."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{Title: "Get managed key", ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: false},
		},
		minRole:              auth.Viewer,
		zoneCertRulesAllowed: true,
		requiresZone:         true,
		run:                  (*Server).toolGetManagedKey,
	},
	{
		def: Tool{
			Name:        "create_managed_key",
			Description: "Generate a new managed asymmetric or post-quantum key (ML-DSA, SLH-DSA, ML-KEM, Composite ML-DSA, RSA, ECDSA, Ed25519/Ed448, X25519/X448) in a zone or global vault.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"key_id", "algorithm"},
				"properties": map[string]any{
					"zone":            map[string]any{"type": "string", "description": "DNS zone name (omit for a global administrator managed key)."},
					"key_id":          map[string]any{"type": "string", "description": "Unique key identifier."},
					"algorithm":       map[string]any{"type": "string", "description": "Key algorithm name (e.g. ecdsa-p384, rsa-4096, ed25519, ml-dsa-65, slh-dsa-sha2-128s, ml-kem-768, mldsa65-ecdsa-p384)."},
					"usage":           map[string]any{"type": "string", "description": "Key usage label (e.g. tls, signing, kem, custom)."},
					"description":     map[string]any{"type": "string", "maxLength": 500},
					"rotate_on_renew": map[string]any{"type": "boolean", "description": "Whether linked certificates rotate this key on renewal (default false)."},
					"owner_record":    map[string]any{"type": "string", "description": "Optional record FQDN for per-record self-service key ownership."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{Title: "Create managed key", ReadOnlyHint: false, DestructiveHint: false, IdempotentHint: false, OpenWorldHint: false},
		},
		minRole:                auth.Viewer,
		requiresZone:           true,
		requiresZoneCertManage: true,
		zoneCertRulesAllowed:   true,
		write:                  true,
		run:                    (*Server).toolCreateManagedKey,
	},
	{
		def: Tool{
			Name:        "import_managed_key",
			Description: "Import an existing classical or post-quantum PKCS#8 private key into the zone or global managed key vault.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"key_id", "private_key_pem"},
				"properties": map[string]any{
					"zone":            map[string]any{"type": "string", "description": "DNS zone name (omit for a global administrator managed key)."},
					"key_id":          map[string]any{"type": "string", "description": "Unique key identifier."},
					"private_key_pem": map[string]any{"type": "string", "description": "Private key PEM (plaintext or encrypted PKCS#8)."},
					"passphrase":      map[string]any{"type": "string", "description": "Optional passphrase for encrypted PKCS#8 input."},
					"usage":           map[string]any{"type": "string"},
					"description":     map[string]any{"type": "string", "maxLength": 500},
					"rotate_on_renew": map[string]any{"type": "boolean"},
					"owner_record":    map[string]any{"type": "string"},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{Title: "Import managed key", ReadOnlyHint: false, DestructiveHint: false, IdempotentHint: false, OpenWorldHint: false},
		},
		minRole:                auth.Viewer,
		requiresZone:           true,
		requiresZoneCertManage: true,
		zoneCertRulesAllowed:   true,
		write:                  true,
		run:                    (*Server).toolImportManagedKey,
	},
	{
		def: Tool{
			Name:        "rotate_managed_key",
			Description: "Generate or import a new official version (vN+1) of an existing managed key while retaining previous versions.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"key_id"},
				"properties": map[string]any{
					"zone":            map[string]any{"type": "string", "description": "DNS zone name (omit for a global managed key)."},
					"key_id":          map[string]any{"type": "string", "description": "Managed key identifier."},
					"algorithm":       map[string]any{"type": "string", "description": "Optional new algorithm for the rotated version."},
					"private_key_pem": map[string]any{"type": "string", "description": "Optional private key PEM to import as the new version."},
					"passphrase":      map[string]any{"type": "string", "description": "Optional passphrase for encrypted private_key_pem."},
					"reason":          map[string]any{"type": "string", "maxLength": 128, "description": "Rotation reason recorded in key history."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{Title: "Rotate managed key", ReadOnlyHint: false, DestructiveHint: false, IdempotentHint: false, OpenWorldHint: false},
		},
		minRole:                auth.Viewer,
		requiresZone:           true,
		requiresZoneCertManage: true,
		zoneCertRulesAllowed:   true,
		write:                  true,
		run:                    (*Server).toolRotateManagedKey,
	},
	{
		def: Tool{
			Name:        "generate_managed_key_csr",
			Description: "Generate a PKCS#10 Certificate Signing Request (CSR) signed by the current version of a managed key (classical or PQC).",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"key_id", "common_name"},
				"properties": map[string]any{
					"zone":         map[string]any{"type": "string", "description": "DNS zone name (omit for a global managed key)."},
					"key_id":       map[string]any{"type": "string", "description": "Managed key identifier."},
					"common_name":  map[string]any{"type": "string", "description": "Subject Common Name (CN)."},
					"sans":         map[string]any{"type": []string{"array", "null"}, "items": map[string]any{"type": "string"}, "description": "Optional DNS Subject Alternative Names."},
					"organization": map[string]any{"type": "string", "maxLength": 256},
					"country":      map[string]any{"type": "string", "maxLength": 8},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{Title: "Generate managed key CSR", ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: false, OpenWorldHint: false},
		},
		minRole:                auth.Viewer,
		requiresZone:           true,
		requiresZoneCertManage: true,
		zoneCertRulesAllowed:   true,
		run:                    (*Server).toolGenerateManagedKeyCSR,
	},
	{
		def: Tool{
			Name:        "list_managed_key_versions",
			Description: "List all retained versions (current and historical) of a zone or global managed key, newest first (no private material).",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"key_id"},
				"properties": map[string]any{
					"zone":     map[string]any{"type": "string", "description": "DNS zone name (omit for a global managed key)."},
					"key_id":   map[string]any{"type": "string", "description": "Managed key identifier."},
					"page":     map[string]any{"type": "integer", "minimum": 1, "maximum": 1000000},
					"per_page": map[string]any{"oneOf": []any{map[string]any{"type": "integer", "minimum": 1, "maximum": 1000}, map[string]any{"const": "all"}}},
					"cursor":   map[string]any{"type": "string"},
					"limit":    map[string]any{"oneOf": []any{map[string]any{"type": "integer", "minimum": 1, "maximum": 1000}, map[string]any{"const": "all"}}},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{Title: "List managed key versions", ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: false},
		},
		minRole:              auth.Viewer,
		zoneCertRulesAllowed: true,
		requiresZone:         true,
		run:                  (*Server).toolListManagedKeyVersions,
	},
	{
		def: Tool{
			Name:        "get_managed_key_private",
			Description: "Download the private key PEM of a managed key version (or latest) in plaintext PKCS#8 by default (or encrypted PKCS#8 when requested or enforced by server policy).",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"key_id"},
				"properties": map[string]any{
					"zone":       map[string]any{"type": "string", "description": "DNS zone name (omit for a global managed key)."},
					"key_id":     map[string]any{"type": "string", "description": "Managed key identifier."},
					"version":    map[string]any{"type": "string", "description": "Version number or \"latest\" (default \"latest\")."},
					"pqc_format": map[string]any{"type": "string", "enum": []string{"seed", "expanded", "both"}, "description": "Optional PKCS#8 encoding for PQC keys (default seed)."},
					"encrypted":  map[string]any{"type": "boolean", "description": "Return PKCS#8 encrypted PEM instead of plaintext."},
					"passphrase": map[string]any{"type": "string", "description": "Passphrase (>= 12 chars) when encrypted is true or required by server policy."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{Title: "Get managed private key", ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: false},
		},
		minRole:                  auth.Viewer,
		requiresZone:             true,
		requiresZoneCertDownload: true,
		zoneCertPrivate:          true,
		zoneCertRulesAllowed:     true,
		noCache:                  true,
		run:                      (*Server).toolGetManagedKeyPrivate,
	},
	{
		def: Tool{
			Name:        "delete_managed_key",
			Description: "Delete an unbound managed key from a zone or global vault (refused with key_in_use if bound to a certificate).",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"key_id"},
				"properties": map[string]any{
					"zone":   map[string]any{"type": "string", "description": "DNS zone name (omit for a global managed key)."},
					"key_id": map[string]any{"type": "string", "description": "Managed key identifier."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{Title: "Delete managed key", ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false, OpenWorldHint: false},
		},
		minRole:                auth.Viewer,
		requiresZone:           true,
		requiresZoneCertManage: true,
		zoneCertRulesAllowed:   true,
		write:                  true,
		run:                    (*Server).toolDeleteManagedKey,
	},

	// F23 ACME profiles and shared account key rotation (2 tools).
	{
		def: Tool{
			Name:        "list_acme_profiles",
			Description: "List configured ACME provider profiles, shared account status (without EAB secrets), and supported asymmetric/PQC key algorithms.",
			InputSchema: map[string]any{
				"type":                 "object",
				"properties":           map[string]any{},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{Title: "List ACME profiles", ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: false},
		},
		minRole:              auth.Viewer,
		zoneCertRulesAllowed: true,
		requiresZone:         true,
		run:                  (*Server).toolListACMEProfiles,
	},
	{
		def: Tool{
			Name:        "roll_zone_acme_account_key",
			Description: "Rotate the shared ACME account key for a zone certificate provider profile via RFC 8555 keyChange. Global administrator only.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"profile"},
				"properties": map[string]any{
					"profile":   map[string]any{"type": "string", "description": "ACME provider profile name."},
					"algorithm": map[string]any{"type": "string", "description": "Optional new ACME account key algorithm (e.g. ecdsa-p384, ecdsa-p256, rsa-4096)."},
				},
				"additionalProperties": false,
			},
			Annotations: ToolAnnotations{Title: "Roll zone ACME account key", ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false, OpenWorldHint: true},
		},
		minRole:     auth.Administrator,
		globalAdmin: true,
		write:       true,
		run:         (*Server).toolRollZoneACMEAccountKey,
	},
}

func toolByName(name string) (toolSpec, bool) {
	for _, t := range catalog {
		if t.def.Name == name {
			return t, true
		}
	}
	return toolSpec{}, false
}

// allowedTools returns only the tools the authenticated token is permitted to invoke (specs/012:22, specs/022).
// It inspects only auth roles, tenant/group grants, and zone/view names; record data is never consulted (specs/012:51).
func (s *Server) allowedTools(r *request) ([]Tool, error) {
	globalAdmin := false
	err := r.caller.Check(r, auth.Request{Action: auth.ManageServer})
	switch {
	case err == nil:
		globalAdmin = true
	case errors.Is(err, auth.ErrForbidden):
	default:
		return nil, err
	}

	isTenantAdmin := false
	if !globalAdmin {
		isTenantAdmin, err = r.caller.IsAnyTenantAdmin(r)
		if err != nil {
			return nil, err
		}
	}

	var maxRole auth.Role
	var maxGroupRole auth.GroupRole
	anyCanBindGroup := false
	anyCanManageDNSSEC := false
	anyCanReadTSIG := false
	anyCanManageTSIG := false
	anyCanManageGenerate := false
	anyCanManageZoneCert := false
	anyCanDownloadZoneCert := false
	anyZoneHasDNS01 := false
	if globalAdmin {
		maxRole = auth.Administrator
		maxGroupRole = auth.GroupAdmin
		anyCanBindGroup = true
		anyCanManageDNSSEC = true
		anyCanReadTSIG = true
		anyCanManageTSIG = true
		anyCanManageGenerate = true
		anyCanManageZoneCert = true
		anyCanDownloadZoneCert = true
		anyZoneHasDNS01 = true
	} else {
		for _, z := range s.Store.ZoneInfos() {
			role, err := r.caller.Role(r, z.Zone)
			if err != nil {
				return nil, err
			}
			if role == "" {
				continue
			}
			views, err := s.Store.ListViews(r, z.Zone)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return nil, err
			}
			names := make([]string, len(views))
			for i, v := range views {
				names[i] = v.View
			}
			visible, defRole, accessibleViews, caps, err := r.caller.ZoneSummary(r, z.Zone, names)
			if err != nil {
				return nil, err
			}
			if !visible {
				continue
			}
			if defRole != "" {
				dns01 := s.isZoneDNS01Enabled(r, z.Zone)
				if dns01 {
					anyZoneHasDNS01 = true
				}
				if caps.ManageDNSSEC {
					anyCanManageDNSSEC = true
				}
				if defRole.AtLeast(auth.Editor) && caps.ManageTSIG {
					anyCanManageTSIG = true
				}
				if !anyCanReadTSIG {
					if r.caller.Check(r, auth.Request{Action: auth.ReadTSIGKeys, Zone: z.Zone}) == nil {
						anyCanReadTSIG = true
					}
				}
				if !anyCanManageZoneCert {
					if r.caller.CanManageZoneCertificate(r, z.Zone) == nil || (defRole.AtLeast(auth.Editor) && dns01) {
						anyCanManageZoneCert = true
					}
				}
				if !anyCanDownloadZoneCert {
					if r.caller.CanDownloadZoneCertificate(r, z.Zone, store.DefaultZoneCertID) == nil || (defRole.AtLeast(auth.Editor) && dns01) {
						anyCanDownloadZoneCert = true
					}
				}
			}
			if !anyCanBindGroup {
				if caps.ManageGroupsBinding && defRole.AtLeast(auth.Editor) {
					anyCanBindGroup = true
				} else {
					for _, vn := range accessibleViews {
						if r.caller.Check(r, auth.Request{Action: auth.ManageGroupsBinding, Zone: z.Zone, View: vn}) == nil {
							anyCanBindGroup = true
							break
						}
					}
				}
			}
			if !anyCanManageGenerate && caps.ManageGenerate {
				if defRole.AtLeast(auth.Editor) && r.caller.Check(r, auth.Request{Action: auth.EditRecords, Zone: z.Zone}, auth.Request{Action: auth.ManageGenerate, Zone: z.Zone}) == nil {
					anyCanManageGenerate = true
				} else {
					for _, vn := range accessibleViews {
						if r.caller.Check(r, auth.Request{Action: auth.EditRecords, Zone: z.Zone, View: vn}, auth.Request{Action: auth.ManageGenerate, Zone: z.Zone}) == nil {
							anyCanManageGenerate = true
							break
						}
					}
				}
			}
			switch {
			case role.AtLeast(auth.Administrator):
				maxRole = auth.Administrator
			case role.AtLeast(auth.ZoneAdmin) && !maxRole.AtLeast(auth.ZoneAdmin):
				maxRole = auth.ZoneAdmin
			case role.AtLeast(auth.Editor) && !maxRole.AtLeast(auth.Editor):
				maxRole = auth.Editor
			case role.AtLeast(auth.Viewer) && !maxRole.AtLeast(auth.Viewer):
				maxRole = auth.Viewer
			}
		}
		if ok, err := r.caller.HasAnyGroupRole(r, auth.GroupAdmin); err != nil {
			return nil, err
		} else if ok {
			maxGroupRole = auth.GroupAdmin
		} else if ok, err := r.caller.HasAnyGroupRole(r, auth.GroupEditor); err != nil {
			return nil, err
		} else if ok {
			maxGroupRole = auth.GroupEditor
		} else if ok, err := r.caller.HasAnyGroupRole(r, auth.GroupViewer); err != nil {
			return nil, err
		} else if ok {
			maxGroupRole = auth.GroupViewer
		}
	}

	if !globalAdmin && r.identity.HasCertificates && r.identity.DownloadZoneCertificates {
		anyCanDownloadZoneCert = true
	}

	allowRuleCerts := anyZoneHasDNS01 || r.identity.HasCertificates
	out := make([]Tool, 0, len(catalog))
	for _, t := range catalog {
		if r.identity.ACMEOnly && !t.acmeAllowed {
			continue
		}
		if r.identity.HasRules && !t.acmeAllowed && (!allowRuleCerts || !t.zoneCertRulesAllowed) && (!r.identity.HasViews || !t.viewsRuleAllowed) {
			continue
		}
		if t.zoneCertPrivate && !s.mcpZoneCertPrivateAllowed() {
			continue
		}
		if !s.keyToolAllowedByPolicy(r, t.keyPolicy) {
			continue
		}
		if r.identity.NoRecordGroups && (t.minGroupRole != "" || t.def.Name == "create_record_group") {
			continue
		}
		if t.globalAdmin {
			if !globalAdmin {
				continue
			}
			out = append(out, t.def)
			continue
		}
		if t.tenantAdminAllowed {
			if !globalAdmin && !isTenantAdmin {
				continue
			}
			out = append(out, t.def)
			continue
		}
		if t.minGroupRole != "" && !globalAdmin {
			if t.def.Name == "list_record_groups" {
				if !isTenantAdmin && !maxGroupRole.AtLeast(auth.GroupViewer) {
					continue
				}
			} else if !maxGroupRole.AtLeast(t.minGroupRole) {
				continue
			}
		}
		if t.requiresZone && !globalAdmin && !maxRole.AtLeast(t.minRole) {
			continue
		}
		if t.requiresGroupBind && !globalAdmin && !anyCanBindGroup {
			continue
		}
		if t.requiresDNSSECManage && !globalAdmin && !anyCanManageDNSSEC {
			continue
		}
		if t.requiresTSIGRead && !globalAdmin && !anyCanReadTSIG {
			continue
		}
		if t.requiresTSIGManage && !globalAdmin && !anyCanManageTSIG {
			continue
		}
		if t.requiresGenerateManage && !globalAdmin && !anyCanManageGenerate {
			continue
		}
		if t.requiresZoneCertManage && !globalAdmin && !anyCanManageZoneCert {
			continue
		}
		if t.requiresZoneCertDownload && !globalAdmin && !anyCanDownloadZoneCert {
			continue
		}
		out = append(out, t.def)
	}
	return out, nil
}

func (s *Server) keyToolAllowedByPolicy(r *request, policy keyPolicy) bool {
	mode := s.keyManagementPolicy()
	switch policy {
	case keyPolicyNone, keyPolicyRead:
		return true
	case keyPolicyLifecycle:
		return mode != config.MCPKeyManagementDisabled && r.identity.ManageKeys && !r.identity.HasViews
	case keyPolicyExport:
		return mode == config.MCPKeyManagementFull && r.identity.ExportPrivateKeys && !r.identity.HasViews
	default:
		return false
	}
}

func (s *Server) runTool(r *request, spec toolSpec, args jsontext.Value) (any, error) {
	out, err := s.execTool(r, spec, args)
	if err != nil {
		s.auditKeyFailure(r, spec, args, problemOf(err, spec.write))
	}
	return out, err
}

func (s *Server) execTool(r *request, spec toolSpec, args jsontext.Value) (any, error) {
	if r.identity.ACMEOnly && !spec.acmeAllowed {
		return nil, newProblem("credential_not_accepted", "A token restricted to ACME challenges does not do this.")
	}
	if r.identity.HasRules && !spec.acmeAllowed && !spec.zoneCertRulesAllowed && (!r.identity.HasViews || !spec.viewsRuleAllowed) {
		return nil, newProblem("forbidden", "A token restricted by granular rules cannot perform this operation.")
	}
	if spec.zoneCertPrivate && !s.mcpZoneCertPrivateAllowed() {
		if s.ZoneCertMetrics != nil {
			artifact := "bundle"
			if spec.def.Name == "get_managed_key_private" {
				artifact = "managed_key"
			}
			s.ZoneCertMetrics.RecordDownload(artifact, http.StatusForbidden)
		}
		return nil, newProblem("forbidden", "Downloading certificate or managed private keys via MCP is disabled by mcp.zone_certificates_private_key.")
	}
	if !s.keyToolAllowedByPolicy(r, spec.keyPolicy) {
		switch spec.keyPolicy {
		case keyPolicyExport:
			return nil, newProblem("forbidden", "Private key export via MCP requires mcp.key_management = full and a token with export_private_keys = true.")
		case keyPolicyLifecycle:
			if s.keyManagementPolicy() == config.MCPKeyManagementDisabled {
				return nil, newProblem("forbidden", "Key management via MCP is disabled by server configuration.")
			}
			return nil, newProblem("forbidden", "This token does not have manage_keys enabled.")
		default:
			return nil, newProblem("forbidden", "Your token does not allow this key operation.")
		}
	}
	if spec.globalAdmin {
		if err := r.caller.Check(r, auth.Request{Action: auth.ManageServer}); err != nil {
			return nil, err
		}
	}
	return spec.run(s, r, args)
}
