package mcp

import (
	"encoding/json/jsontext"
	"errors"

	"github.com/patrickbrandao/udns-server/internal/auth"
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

type toolSpec struct {
	def                Tool
	minRole            auth.Role
	minGroupRole       auth.GroupRole
	globalAdmin        bool // requires auth.ManageServer (all-zones administrator token)
	tenantAdminAllowed bool // usable by globalAdmin or tenant_admin (specs/022 §2)
	acmeAllowed        bool // usable by an acme_only or rules-restricted token
	viewsRuleAllowed   bool // usable by a rules-restricted token that also has explicit views
	requiresZone       bool // tool targets a single zone (requires at least one accessible zone in tools/list unless globalAdmin)
	requiresGroupBind  bool // tool attaches/detaches groups on zones (requires ManageGroupsBinding capability)
	write              bool
	run                func(s *Server, r *request, args jsontext.Value) (any, error)
}

// catalog holds the 24 tools defined in specs/012, specs/021, specs/022, D-0055, D-0069, and D-0070.
// Accounts, passwords, tokens, permissions, TSIG keys, and DNSSEC key changes are strictly excluded (specs/012:36-37).
var catalog = []toolSpec{
	{
		def: Tool{
			Name:        "list_zones",
			Description: "List DNS zones visible to the authenticated token in canonical order, with optional search and pagination.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"search":    map[string]any{"type": "string", "minLength": 1, "maxLength": 255, "description": "Filter zones whose name contains this text."},
					"query_log": map[string]any{"type": "boolean", "description": "Filter zones by query logging status."},
					"cursor":    map[string]any{"type": "string", "description": "Opaque pagination cursor returned by a previous call."},
					"limit":     map[string]any{"type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum number of zones to return (default 100)."},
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
			Description: "List record sets (RRsets) of a zone in canonical order, with optional name, type, search, active, and pagination filters.",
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
					"cursor":            map[string]any{"type": "string", "description": "Opaque pagination cursor."},
					"limit":             map[string]any{"type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum number of record sets to return (default 100)."},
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
								"op":              map[string]any{"type": "string", "enum": []string{"put", "delete"}},
								"name":            map[string]any{"type": "string", "description": "Relative owner name (@ for apex)."},
								"type":            map[string]any{"type": "string", "description": "Record type in uppercase."},
								"version":         map[string]any{"type": []string{"string", "null"}, "description": "Version read from the set, or null when creating a new set with put."},
								"ttl":             map[string]any{"type": "integer", "minimum": 0, "maximum": 2147483647, "description": "TTL in seconds (put only; default 3600)."},
								"records":         map[string]any{"type": "array", "minItems": 1, "maxItems": 2500, "items": map[string]any{"type": "string"}, "description": "Record data values (put only)."},
								"disabled":        map[string]any{"type": "boolean", "description": "Disable this record set from DNS answers, DNSSEC, and AXFR (put only)."},
								"comment":         map[string]any{"type": []string{"string", "null"}, "maxLength": 500, "description": "Optional operator comment (put only)."},
								"expires_at":      map[string]any{"type": []string{"string", "null"}, "description": "Optional UTC RFC 3339 instant for automatic removal (put only)."},
								"auto_hints":      map[string]any{"type": "boolean", "description": "Automatically synchronize ipv4hint/ipv6hint on SVCB/HTTPS records (put only)."},
								"sync_ptr":        map[string]any{"type": "boolean", "description": "Synchronize reverse PTR records for A/AAAA edits."},
								"weights":         map[string]any{"type": []string{"array", "null"}, "maxItems": 2500, "items": map[string]any{"type": "integer", "minimum": 1, "maximum": 4294967295}, "description": "Positive per-record weights for Weighted Round Robin on A/AAAA (put only)."},
								"override_groups": map[string]any{"type": "boolean", "description": "When true, prevent record groups with merge=true from merging into this explicit record set (put only)."},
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
					"name":        map[string]any{"type": "string", "description": "Complete DNS zone name to create, such as example.com."},
					"nameservers": map[string]any{"type": "array", "minItems": 1, "maxItems": 20, "items": map[string]any{"type": "string"}, "description": "Authoritative nameserver hostnames, each ending in a dot."},
					"contact":     map[string]any{"type": "string", "description": "SOA contact mailbox in DNS format ending in a dot, such as hostmaster.example.net."},
					"tenant_id":   map[string]any{"type": []string{"string", "null"}, "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Optional tenant slug for the new zone (required for tenant administrators)."},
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
					"zone":      map[string]any{"type": "string", "description": "Complete DNS zone name."},
					"view":      map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Optional named view identifier (omit for the default view)."},
					"content":   map[string]any{"type": "string", "description": "Zone file or cloud JSON content to import."},
					"format":    map[string]any{"type": "string", "enum": []string{"auto", "bind", "route53", "cloudflare", "gcp", "azure", "technitium"}, "description": "Input format (default auto)."},
					"overwrite": map[string]any{"type": "boolean", "description": "When true, remove existing non-apex records absent from the import."},
					"dry_run":   map[string]any{"type": "boolean", "description": "When true, validate and preview without writing."},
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
			Description: "Export active records of a zone as an RFC 1035 BIND zone file (including disabled and comment metadata).",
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
	if globalAdmin {
		maxRole = auth.Administrator
		maxGroupRole = auth.GroupAdmin
		anyCanBindGroup = true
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

	out := make([]Tool, 0, len(catalog))
	for _, t := range catalog {
		if r.identity.ACMEOnly && !t.acmeAllowed {
			continue
		}
		if r.identity.HasRules && !t.acmeAllowed && (!r.identity.HasViews || !t.viewsRuleAllowed) {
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
		out = append(out, t.def)
	}
	return out, nil
}

func (s *Server) runTool(r *request, spec toolSpec, args jsontext.Value) (any, error) {
	if r.identity.ACMEOnly && !spec.acmeAllowed {
		return nil, newProblem("credential_not_accepted", "A token restricted to ACME challenges does not do this.")
	}
	if r.identity.HasRules && !spec.acmeAllowed && (!r.identity.HasViews || !spec.viewsRuleAllowed) {
		return nil, newProblem("forbidden", "A token restricted by granular rules cannot perform this operation.")
	}
	if spec.globalAdmin {
		if err := r.caller.Check(r, auth.Request{Action: auth.ManageServer}); err != nil {
			return nil, err
		}
	}
	return spec.run(s, r, args)
}
