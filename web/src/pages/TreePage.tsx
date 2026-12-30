import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
  type ReactNode,
} from "react";
import { Link, useNavigate } from "react-router";
import { api, errorMessage } from "../api/client";
import type {
  DomainTree,
  GroupTree,
  GroupTreeRecord,
  GroupZoneLink,
  TreeRecordGroupNode,
  TreeRRsetSummary,
  TreeTldNode,
  TreeViewSummary,
  TreeZoneLeaf,
  TreeZoneNode,
  ZoneKind,
  ZoneTree,
  ZoneTreeBranch,
  ZoneTreeNode,
} from "../api/types";
import { useResource } from "../hooks/useResource";
import { canSeeRecordGroups, isTenantAdmin } from "../layout/access";
import { Page } from "../layout/Page";
import { useAccount } from "../session/context";
import { LoadError, Loading } from "../ui/Async";
import { Badge } from "../ui/Badge";
import { Button } from "../ui/Button";
import { Data } from "../ui/Data";
import { DnssecBadge } from "../ui/DnssecBadge";
import { Checkbox, TextField } from "../ui/fields";
import { Notice } from "../ui/Notice";
import { writeZonesViewPreference } from "../ui/preferences";
import { keyOf, plain, raw, type AnyText } from "../untrusted";
import { groupPath } from "./groups/path";
import { generateRuleHref, groupRecordHref, zoneHostHref, zoneRecordHref } from "./navigationLinks";
import { zonePath } from "./zone/path";

const kindLabels: Record<Exclude<ZoneKind, "primary">, string> = {
  secondary: "Secondary",
  catalog: "Catalog",
  secondary_catalog: "Secondary catalog",
};

type TreePayload =
  | { kind: "root-domains"; totalZones: number }
  | { kind: "root-groups"; totalGroups: number }
  | { kind: "tld"; tld: TreeTldNode }
  | { kind: "zone"; zone: TreeZoneLeaf; zoneTree?: ZoneTree | undefined }
  | { kind: "view"; zone: TreeZoneLeaf; view: TreeViewSummary }
  | {
      kind: "host";
      zone: TreeZoneLeaf;
      viewName: string | null;
      node: ZoneTreeNode;
      branch?: ZoneTreeBranch | undefined;
    }
  | {
      kind: "rrset";
      zone: TreeZoneLeaf;
      viewName: string | null;
      relativeName: AnyText;
      fqdn: AnyText;
      rrset: TreeRRsetSummary;
    }
  | { kind: "generate"; zone: TreeZoneLeaf; viewName: string | null; count: number }
  | { kind: "linked-groups-folder"; zone: TreeZoneLeaf; viewName: string | null; groups: string[] }
  | {
      kind: "linked-group";
      zone: TreeZoneLeaf;
      viewName: string | null;
      groupName: string;
      groupTree?: GroupTree | undefined;
    }
  | {
      kind: "load-more-hosts";
      zone: TreeZoneLeaf;
      viewName: string | null;
      prefix?: AnyText | undefined;
      cursor: string;
      targetBranchKey: string;
    }
  | { kind: "group"; group: TreeRecordGroupNode; groupTree?: GroupTree | undefined }
  | { kind: "group-records-folder"; group: TreeRecordGroupNode; totalRecords: number }
  | { kind: "group-record"; groupName: string; record: GroupTreeRecord }
  | { kind: "load-more-group-records"; groupName: string; cursor: string }
  | { kind: "group-zones-folder"; group: TreeRecordGroupNode; links: GroupZoneLink[] }
  | { kind: "group-zone-link"; groupName: string; link: GroupZoneLink };

interface TreeItemNode {
  id: string;
  parentId: string | null;
  level: number;
  label: ReactNode;
  plainLabel: string;
  searchText: string;
  expandable: boolean;
  expanded: boolean;
  loading?: boolean;
  error?: unknown;
  matchedFilter?: boolean;
  payload: TreePayload;
  children: TreeItemNode[];
}

function zoneCacheKey(zoneName: AnyText, viewKey: string): string {
  return `${keyOf(zoneName)}\0${viewKey}`;
}

function branchCacheKey(zoneName: AnyText, viewKey: string, prefixKey: string): string {
  return `${keyOf(zoneName)}\0${viewKey}\0${prefixKey}`;
}

function indexPreloadedNodes(
  map: Map<string, ZoneTreeBranch>,
  zoneName: AnyText,
  viewKey: string,
  branch: ZoneTreeBranch,
) {
  const visit = (node: ZoneTreeNode) => {
    if (node.children !== undefined && node.children.length > 0) {
      map.set(branchCacheKey(zoneName, viewKey, keyOf(node.relative_name)), {
        view: branch.view,
        prefix: node.relative_name,
        disabled: branch.disabled,
        total_children: node.child_count,
        next_cursor: node.next_cursor,
        children: node.children,
        records: node.records,
        generate_rule_count: branch.generate_rule_count,
        linked_groups: branch.linked_groups,
      });
      for (const child of node.children) visit(child);
    }
  };
  for (const child of branch.children) visit(child);
}

/** Lazy hierarchical Domain Tree (/tree) for DNS Domains and Record Groups with WAI-ARIA TreeView keyboard navigation. */
export function TreePage() {
  const account = useAccount();
  const navigate = useNavigate();
  const canCreate = account.administrator || isTenantAdmin(account);
  const showGroupsBranch = canSeeRecordGroups(account);

  const [includeDisabled, setIncludeDisabled] = useState(true);
  const [filterText, setFilterText] = useState("");
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(
    () => new Set(["root:domains", "root:groups"]),
  );
  const [selectedId, setSelectedId] = useState<string>("root:domains");
  const [focusedId, setFocusedId] = useState<string>("root:domains");

  const [zoneTrees, setZoneTrees] = useState<ReadonlyMap<string, ZoneTree>>(() => new Map());
  const [branches, setBranches] = useState<ReadonlyMap<string, ZoneTreeBranch>>(() => new Map());
  const [groupTrees, setGroupTrees] = useState<ReadonlyMap<string, GroupTree>>(() => new Map());
  const [loadingNodes, setLoadingNodes] = useState<ReadonlySet<string>>(() => new Set());
  const [nodeErrors, setNodeErrors] = useState<ReadonlyMap<string, unknown>>(() => new Map());

  const controllersRef = useRef<Map<string, AbortController>>(new Map());
  const itemRefs = useRef<Map<string, HTMLDivElement>>(new Map());

  const abortAll = useCallback(() => {
    for (const ctrl of controllersRef.current.values()) ctrl.abort();
    controllersRef.current.clear();
  }, []);

  const abortSubtree = useCallback((nodeId: string) => {
    for (const [id, ctrl] of controllersRef.current) {
      if (id === nodeId || id.startsWith(`${nodeId}/`)) {
        ctrl.abort();
        controllersRef.current.delete(id);
      }
    }
    setLoadingNodes((prev) => {
      let changed = false;
      const next = new Set(prev);
      for (const id of prev) {
        if (id === nodeId || id.startsWith(`${nodeId}/`)) {
          next.delete(id);
          changed = true;
        }
      }
      return changed ? next : prev;
    });
  }, []);

  useEffect(() => abortAll, [abortAll]);

  const rootRes = useResource<DomainTree>(`domain-tree/${String(includeDisabled)}`, (signal) =>
    api.getDomainTree(signal, { includeDisabled }),
  );

  const toggleIncludeDisabled = (next: boolean) => {
    abortAll();
    setIncludeDisabled(next);
    setExpanded(new Set(["root:domains", "root:groups"]));
    setSelectedId((prev) => (prev === "root:groups" ? "root:groups" : "root:domains"));
    setFocusedId((prev) => (prev === "root:groups" ? "root:groups" : "root:domains"));
    setZoneTrees(new Map());
    setBranches(new Map());
    setGroupTrees(new Map());
    setLoadingNodes(new Set());
    setNodeErrors(new Map());
  };

  const fetchZoneNode = useCallback(
    (
      nodeId: string,
      zoneName: AnyText,
      options: {
        view?: string | undefined;
        prefix?: AnyText | undefined;
        cursor?: string | undefined;
        appendToBranchKey?: string | undefined;
      } = {},
    ) => {
      const existing = controllersRef.current.get(nodeId);
      existing?.abort();
      const controller = new AbortController();
      controllersRef.current.set(nodeId, controller);

      setLoadingNodes((prev) => new Set(prev).add(nodeId));
      setNodeErrors((prev) => {
        if (!prev.has(nodeId)) return prev;
        const next = new Map(prev);
        next.delete(nodeId);
        return next;
      });

      const viewKey = options.view ?? "";
      api
        .getZoneTree(
          zoneName,
          {
            view: options.view,
            prefix: options.prefix,
            depth: 1,
            includeInherited: true,
            includeDisabled,
            cursor: options.cursor,
          },
          controller.signal,
        )
        .then(
          (res) => {
            if (controller.signal.aborted) return;
            if (options.prefix === undefined && options.cursor === undefined) {
              setZoneTrees((prev) => {
                const next = new Map(prev);
                next.set(zoneCacheKey(zoneName, viewKey), res);
                if (viewKey === "" && res.branch !== null) {
                  const effView = res.branch.view ?? "@default";
                  next.set(zoneCacheKey(zoneName, effView), res);
                }
                return next;
              });
            }
            if (res.branch !== null) {
              const b = res.branch;
              const effViewKey = b.view ?? "@default";
              const prefixKey = options.prefix !== undefined ? keyOf(options.prefix) : "";
              const targetKey =
                options.appendToBranchKey ?? branchCacheKey(zoneName, effViewKey, prefixKey);
              setBranches((prev) => {
                const next = new Map(prev);
                if (options.cursor !== undefined) {
                  const prior = next.get(targetKey);
                  if (prior !== undefined) {
                    const seen = new Set(prior.children.map((c) => keyOf(c.relative_name)));
                    const merged = [
                      ...prior.children,
                      ...b.children.filter((c) => !seen.has(keyOf(c.relative_name))),
                    ];
                    next.set(targetKey, {
                      ...b,
                      children: merged,
                    });
                  } else {
                    next.set(targetKey, b);
                  }
                } else {
                  next.set(targetKey, b);
                }
                indexPreloadedNodes(next, zoneName, effViewKey, b);
                return next;
              });
            }
          },
          (error: unknown) => {
            if (controller.signal.aborted) return;
            setNodeErrors((prev) => new Map(prev).set(nodeId, error));
          },
        )
        .finally(() => {
          if (controllersRef.current.get(nodeId) === controller) {
            controllersRef.current.delete(nodeId);
          }
          setLoadingNodes((prev) => {
            if (!prev.has(nodeId)) return prev;
            const next = new Set(prev);
            next.delete(nodeId);
            return next;
          });
        });
    },
    [includeDisabled],
  );

  const fetchGroupNode = useCallback(
    (nodeId: string, groupName: string, cursor?: string) => {
      const existing = controllersRef.current.get(nodeId);
      existing?.abort();
      const controller = new AbortController();
      controllersRef.current.set(nodeId, controller);

      setLoadingNodes((prev) => new Set(prev).add(nodeId));
      setNodeErrors((prev) => {
        if (!prev.has(nodeId)) return prev;
        const next = new Map(prev);
        next.delete(nodeId);
        return next;
      });

      api
        .getGroupTree(groupName, { includeDisabled, cursor }, controller.signal)
        .then(
          (res) => {
            if (controller.signal.aborted) return;
            setGroupTrees((prev) => {
              const next = new Map(prev);
              if (cursor !== undefined) {
                const prior = prev.get(groupName);
                if (prior !== undefined) {
                  next.set(groupName, {
                    ...res,
                    records: [...prior.records, ...res.records],
                  });
                  return next;
                }
              }
              next.set(groupName, res);
              return next;
            });
          },
          (error: unknown) => {
            if (controller.signal.aborted) return;
            setNodeErrors((prev) => new Map(prev).set(nodeId, error));
          },
        )
        .finally(() => {
          if (controllersRef.current.get(nodeId) === controller) {
            controllersRef.current.delete(nodeId);
          }
          setLoadingNodes((prev) => {
            if (!prev.has(nodeId)) return prev;
            const next = new Set(prev);
            next.delete(nodeId);
            return next;
          });
        });
    },
    [includeDisabled],
  );

  const filterNeedle = filterText.trim().toLowerCase();

  // Build hierarchical tree structure from DomainTree + lazy-loaded caches.
  const { roots, nodeById, visibleList } = useMemo(() => {
    const data = rootRes.data;
    if (data === undefined) {
      return {
        roots: [] as TreeItemNode[],
        nodeById: new Map<string, TreeItemNode>(),
        visibleList: [] as TreeItemNode[],
      };
    }

    const isOpen = (id: string) => expanded.has(id);

    const buildHostChildren = (
      parentId: string,
      level: number,
      zone: TreeZoneLeaf,
      viewName: string | null,
      viewKey: string,
      branch: ZoneTreeBranch,
      includeApexAndMeta: boolean,
    ): TreeItemNode[] => {
      const items: TreeItemNode[] = [];

      if (includeApexAndMeta) {
        for (const rr of branch.records) {
          const rid = `${parentId}/rr:@:${rr.type}:${rr.origin}:${rr.source_group ?? ""}`;
          items.push({
            id: rid,
            parentId,
            level,
            plainLabel: `@ ${rr.type}`,
            searchText: `@ ${rr.type} ${plain(zone.name)} ${rr.source_group ?? ""}`.toLowerCase(),
            label: (
              <span className="tree-label-content">
                <code className="tree-name">@</code> <Badge tone="neutral">{rr.type}</Badge>
                {rr.origin === "group" && rr.source_group !== null && (
                  <>
                    {" "}
                    <Badge tone="info">Group: {rr.source_group}</Badge>
                  </>
                )}
                {rr.origin === "template" && (
                  <>
                    {" "}
                    <Badge tone="neutral">Template</Badge>
                  </>
                )}
                {rr.overridden && (
                  <>
                    {" "}
                    <Badge tone="neutral">Overridden</Badge>
                  </>
                )}
                {rr.disabled && (
                  <>
                    {" "}
                    <Badge tone="warning">Disabled</Badge>
                  </>
                )}
                {!rr.active && (
                  <>
                    {" "}
                    <Badge tone="warning">Inactive</Badge>
                  </>
                )}
              </span>
            ),
            expandable: false,
            expanded: false,
            payload: {
              kind: "rrset",
              zone,
              viewName,
              relativeName: "@",
              fqdn: zone.name,
              rrset: rr,
            },
            children: [],
          });
        }
      }

      for (const child of branch.children) {
        const hostId = `${parentId}/host:${keyOf(child.relative_name)}`;
        const childBranchKey = branchCacheKey(zone.name, viewKey, keyOf(child.relative_name));
        const loadedSub = branches.get(childBranchKey);
        const childHasKids = child.has_children || child.records.length > 0;
        const open = isOpen(hostId);
        const subChildren: TreeItemNode[] = [];

        if (open) {
          for (const rr of child.records) {
            const rid = `${hostId}/rr:${rr.type}:${rr.origin}:${rr.source_group ?? ""}`;
            subChildren.push({
              id: rid,
              parentId: hostId,
              level: level + 1,
              plainLabel: `${plain(child.relative_name)} ${rr.type}`,
              searchText:
                `${plain(child.fqdn)} ${plain(child.relative_name)} ${rr.type} ${rr.source_group ?? ""}`.toLowerCase(),
              label: (
                <span className="tree-label-content">
                  <code className="tree-name">
                    <Data value={child.label} />
                  </code>{" "}
                  <Badge tone="neutral">{rr.type}</Badge>
                  {rr.origin === "group" && rr.source_group !== null && (
                    <>
                      {" "}
                      <Badge tone="info">Group: {rr.source_group}</Badge>
                    </>
                  )}
                  {rr.origin === "template" && (
                    <>
                      {" "}
                      <Badge tone="neutral">Template</Badge>
                    </>
                  )}
                  {rr.overridden && (
                    <>
                      {" "}
                      <Badge tone="neutral">Overridden</Badge>
                    </>
                  )}
                  {rr.disabled && (
                    <>
                      {" "}
                      <Badge tone="warning">Disabled</Badge>
                    </>
                  )}
                  {!rr.active && (
                    <>
                      {" "}
                      <Badge tone="warning">Inactive</Badge>
                    </>
                  )}
                </span>
              ),
              expandable: false,
              expanded: false,
              payload: {
                kind: "rrset",
                zone,
                viewName,
                relativeName: child.relative_name,
                fqdn: child.fqdn,
                rrset: rr,
              },
              children: [],
            });
          }
          if (loadedSub !== undefined) {
            subChildren.push(
              ...buildHostChildren(hostId, level + 1, zone, viewName, viewKey, loadedSub, false),
            );
          }
        }

        items.push({
          id: hostId,
          parentId,
          level,
          plainLabel: plain(child.label),
          searchText:
            `${plain(child.fqdn)} ${plain(child.relative_name)} ${plain(child.label)}`.toLowerCase(),
          label: (
            <span className="tree-label-content">
              <code className="tree-name">
                <Data value={child.label} />
              </code>{" "}
              <span className="tree-meta">
                {child.rrset_count} {child.rrset_count === 1 ? "set" : "sets"}
              </span>
              {child.group_rrset_count > 0 && (
                <>
                  {" "}
                  <Badge tone="info">{child.group_rrset_count} group</Badge>
                </>
              )}
            </span>
          ),
          expandable: childHasKids,
          expanded: open,
          loading: loadingNodes.has(hostId),
          error: nodeErrors.get(hostId),
          payload: {
            kind: "host",
            zone,
            viewName,
            node: child,
            branch: loadedSub,
          },
          children: subChildren,
        });
      }

      if (branch.next_cursor !== null) {
        const prefixKey = raw(branch.prefix) === raw("") ? "" : keyOf(branch.prefix);
        const moreId = `${parentId}/more:${prefixKey}`;
        const targetKey = branchCacheKey(zone.name, viewKey, prefixKey);
        const remaining = Math.max(0, branch.total_children - branch.children.length);
        items.push({
          id: moreId,
          parentId,
          level,
          plainLabel: `Load more children (${String(remaining)} remaining)`,
          searchText: "",
          label: (
            <span className="tree-label-content tree-load-more">
              Load more children ({remaining} remaining)…
            </span>
          ),
          expandable: false,
          expanded: false,
          loading: loadingNodes.has(moreId),
          error: nodeErrors.get(moreId),
          payload: {
            kind: "load-more-hosts",
            zone,
            viewName,
            prefix: prefixKey === "" ? undefined : branch.prefix,
            cursor: branch.next_cursor,
            targetBranchKey: targetKey,
          },
          children: [],
        });
      }

      if (includeApexAndMeta && branch.generate_rule_count > 0) {
        const genId = `${parentId}/generate`;
        items.push({
          id: genId,
          parentId,
          level,
          plainLabel: `$GENERATE (${String(branch.generate_rule_count)})`,
          searchText: `$generate generate ${plain(zone.name)}`.toLowerCase(),
          label: (
            <span className="tree-label-content">
              <Badge tone="ok">$GENERATE</Badge>{" "}
              <span className="tree-meta">
                {branch.generate_rule_count}{" "}
                {branch.generate_rule_count === 1 ? "active rule" : "active rules"}
              </span>
            </span>
          ),
          expandable: false,
          expanded: false,
          payload: {
            kind: "generate",
            zone,
            viewName,
            count: branch.generate_rule_count,
          },
          children: [],
        });
      }

      if (includeApexAndMeta && branch.linked_groups.length > 0) {
        const lgFolderId = `${parentId}/linked-groups`;
        const lgOpen = isOpen(lgFolderId);
        const lgChildren: TreeItemNode[] = lgOpen
          ? branch.linked_groups.map((groupName) => {
              const lgId = `${lgFolderId}/${groupName}`;
              const gt = groupTrees.get(groupName);
              const gOpen = isOpen(lgId);
              const gRecs: TreeItemNode[] =
                gOpen && gt !== undefined
                  ? gt.records.map((rec) => ({
                      id: `${lgId}/rec:${keyOf(rec.name)}:${rec.type}`,
                      parentId: lgId,
                      level: level + 2,
                      plainLabel: `${plain(rec.name)} ${rec.type}`,
                      searchText: `${groupName} ${plain(rec.name)} ${rec.type}`.toLowerCase(),
                      label: (
                        <span className="tree-label-content">
                          <code className="tree-name">
                            <Data value={rec.name} />
                          </code>{" "}
                          <Badge tone="neutral">{rec.type}</Badge>
                          {rec.merge && <Badge tone="info">Merge</Badge>}
                          {rec.disabled && <Badge tone="warning">Disabled</Badge>}
                        </span>
                      ),
                      expandable: false,
                      expanded: false,
                      payload: { kind: "group-record", groupName, record: rec },
                      children: [],
                    }))
                  : [];
              return {
                id: lgId,
                parentId: lgFolderId,
                level: level + 1,
                plainLabel: groupName,
                searchText: `${groupName} linked group ${plain(zone.name)}`.toLowerCase(),
                label: (
                  <span className="tree-label-content">
                    <code className="tree-name">{groupName}</code> <Badge tone="info">Group</Badge>
                  </span>
                ),
                expandable: true,
                expanded: gOpen,
                loading: loadingNodes.has(lgId),
                error: nodeErrors.get(lgId),
                payload: { kind: "linked-group", zone, viewName, groupName, groupTree: gt },
                children: gRecs,
              };
            })
          : [];
        items.push({
          id: lgFolderId,
          parentId,
          level,
          plainLabel: `Linked record groups (${String(branch.linked_groups.length)})`,
          searchText: `linked record groups ${branch.linked_groups.join(" ")}`.toLowerCase(),
          label: (
            <span className="tree-label-content">
              <span>Linked record groups</span>{" "}
              <span className="tree-meta">({branch.linked_groups.length})</span>
            </span>
          ),
          expandable: true,
          expanded: lgOpen,
          payload: {
            kind: "linked-groups-folder",
            zone,
            viewName,
            groups: branch.linked_groups,
          },
          children: lgChildren,
        });
      }

      return items;
    };

    const buildZoneNode = (parentId: string, level: number, z: TreeZoneNode): TreeItemNode => {
      const zId = `${parentId}/zone:${keyOf(z.name)}`;
      const zOpen = isOpen(zId);
      const zt = zoneTrees.get(zoneCacheKey(z.name, ""));
      const kids: TreeItemNode[] = [];

      if (zOpen) {
        if (zt !== undefined) {
          const skipViewsLayer =
            zt.views.length === 1 && zt.views[0]?.is_default === true && zt.branch !== null;
          if (skipViewsLayer) {
            const b = branches.get(branchCacheKey(z.name, "@default", "")) ?? zt.branch;
            if (b !== null) {
              kids.push(...buildHostChildren(zId, level + 1, z, null, "@default", b, true));
            }
          } else {
            for (const v of zt.views) {
              const vId = `${zId}/view:${v.name}`;
              const vOpen = isOpen(vId);
              const vBranch = branches.get(branchCacheKey(z.name, v.name, ""));
              const vChildren =
                vOpen && vBranch !== undefined
                  ? buildHostChildren(
                      vId,
                      level + 2,
                      z,
                      v.is_default ? null : v.name,
                      v.name,
                      vBranch,
                      true,
                    )
                  : [];
              kids.push({
                id: vId,
                parentId: zId,
                level: level + 1,
                plainLabel: v.is_default ? "Default view" : `View ${v.name}`,
                searchText:
                  `${v.is_default ? "default view" : v.name} ${plain(z.name)}`.toLowerCase(),
                label: (
                  <span className="tree-label-content">
                    <span>{v.is_default ? "Default view" : v.name}</span>
                    {!v.is_default && (
                      <>
                        {" "}
                        <Badge tone="neutral">View</Badge>
                      </>
                    )}{" "}
                    <span className="tree-meta">
                      {v.rrset_count} {v.rrset_count === 1 ? "set" : "sets"}
                    </span>
                    {v.generate_rule_count > 0 && (
                      <>
                        {" "}
                        <Badge tone="ok">$GENERATE ({v.generate_rule_count})</Badge>
                      </>
                    )}
                  </span>
                ),
                expandable: true,
                expanded: vOpen,
                loading: loadingNodes.has(vId),
                error: nodeErrors.get(vId),
                payload: { kind: "view", zone: z, view: v },
                children: vChildren,
              });
            }
          }
        }
      }
      if (zOpen || filterNeedle !== "") {
        for (const sub of z.subzones ?? []) {
          kids.push(buildZoneNode(zId, level + 1, sub));
        }
      }

      return {
        id: zId,
        parentId,
        level,
        plainLabel: plain(z.name),
        searchText:
          `${plain(z.name)} ${z.kind} ${z.dnssec} ${z.record_groups.join(" ")}`.toLowerCase(),
        label: (
          <span className="tree-label-content">
            <code className="tree-name">
              <Data value={z.name} />
            </code>
            {z.kind !== "primary" && (
              <>
                {" "}
                <Badge tone="neutral">{kindLabels[z.kind]}</Badge>
              </>
            )}
            {z.disabled && (
              <>
                {" "}
                <Badge tone="warning">Disabled</Badge>
              </>
            )}
            {z.dnssec !== "unsigned" && (
              <>
                {" "}
                <DnssecBadge state={z.dnssec} />
              </>
            )}{" "}
            <span className="tree-meta">
              {z.rrset_count} {z.rrset_count === 1 ? "set" : "sets"}
            </span>
            {z.generate_rule_count > 0 && (
              <>
                {" "}
                <Badge tone="ok">$GENERATE</Badge>
              </>
            )}
          </span>
        ),
        expandable: true,
        expanded: zOpen,
        loading: loadingNodes.has(zId),
        error: nodeErrors.get(zId),
        payload: { kind: "zone", zone: z, zoneTree: zt },
        children: kids,
      };
    };

    const tldNodes: TreeItemNode[] = data.tlds.map((tldNode) => {
      const tldId = `root:domains/tld:${keyOf(tldNode.tld)}`;
      const open = isOpen(tldId);
      const zoneItems = open
        ? tldNode.zones.map((z) => buildZoneNode(tldId, 3, z))
        : filterNeedle !== ""
          ? tldNode.zones.map((z) => buildZoneNode(tldId, 3, z))
          : [];
      return {
        id: tldId,
        parentId: "root:domains",
        level: 2,
        plainLabel: `.${plain(tldNode.tld)}`,
        searchText: `.${plain(tldNode.tld)} ${plain(tldNode.tld)}`.toLowerCase(),
        label: (
          <span className="tree-label-content">
            <code className="tree-name">
              .<Data value={tldNode.tld} />
            </code>{" "}
            <span className="tree-meta">
              {tldNode.zone_count} {tldNode.zone_count === 1 ? "zone" : "zones"}
            </span>
          </span>
        ),
        expandable: tldNode.zone_count > 0,
        expanded: open,
        payload: { kind: "tld", tld: tldNode },
        children: zoneItems,
      };
    });

    const domainsRoot: TreeItemNode = {
      id: "root:domains",
      parentId: null,
      level: 1,
      plainLabel: "DNS Domains",
      searchText: "dns domains",
      label: (
        <span className="tree-label-content">
          <strong>DNS Domains</strong>{" "}
          <span className="tree-meta">
            {data.total_zones} {data.total_zones === 1 ? "zone" : "zones"}
          </span>
        </span>
      ),
      expandable: tldNodes.length > 0,
      expanded: isOpen("root:domains"),
      payload: { kind: "root-domains", totalZones: data.total_zones },
      children: isOpen("root:domains") || filterNeedle !== "" ? tldNodes : [],
    };

    const groupItems: TreeItemNode[] = data.record_groups.map((grp) => {
      const gId = `root:groups/group:${grp.name}`;
      const gOpen = isOpen(gId);
      const gt = groupTrees.get(grp.name);
      const kids: TreeItemNode[] = [];

      if (gOpen && gt !== undefined) {
        const recsFolderId = `${gId}/records`;
        const recsOpen = isOpen(recsFolderId);
        const recNodes: TreeItemNode[] = recsOpen
          ? [
              ...gt.records.map((rec) => ({
                id: `${recsFolderId}/rec:${keyOf(rec.name)}:${rec.type}`,
                parentId: recsFolderId,
                level: 4,
                plainLabel: `${plain(rec.name)} ${rec.type}`,
                searchText: `${grp.name} ${plain(rec.name)} ${rec.type}`.toLowerCase(),
                label: (
                  <span className="tree-label-content">
                    <code className="tree-name">
                      <Data value={rec.name} />
                    </code>{" "}
                    <Badge tone="neutral">{rec.type}</Badge>
                    {rec.merge && <Badge tone="info">Merge</Badge>}
                    {rec.disabled && <Badge tone="warning">Disabled</Badge>}
                    {!rec.active && <Badge tone="warning">Inactive</Badge>}
                  </span>
                ),
                expandable: false,
                expanded: false,
                payload: { kind: "group-record" as const, groupName: grp.name, record: rec },
                children: [],
              })),
              ...(gt.next_cursor !== null
                ? [
                    {
                      id: `${recsFolderId}/more`,
                      parentId: recsFolderId,
                      level: 4,
                      plainLabel: "Load more records",
                      searchText: "",
                      label: (
                        <span className="tree-label-content tree-load-more">
                          Load more records ({Math.max(0, gt.total_records - gt.records.length)}{" "}
                          remaining)…
                        </span>
                      ),
                      expandable: false,
                      expanded: false,
                      loading: loadingNodes.has(`${recsFolderId}/more`),
                      error: nodeErrors.get(`${recsFolderId}/more`),
                      payload: {
                        kind: "load-more-group-records" as const,
                        groupName: grp.name,
                        cursor: gt.next_cursor,
                      },
                      children: [],
                    },
                  ]
                : []),
            ]
          : [];

        kids.push({
          id: recsFolderId,
          parentId: gId,
          level: 3,
          plainLabel: `Records (${String(gt.total_records)})`,
          searchText: `records ${grp.name}`.toLowerCase(),
          label: (
            <span className="tree-label-content">
              <span>Records</span> <span className="tree-meta">({gt.total_records})</span>
            </span>
          ),
          expandable: gt.total_records > 0,
          expanded: recsOpen,
          payload: { kind: "group-records-folder", group: grp, totalRecords: gt.total_records },
          children: recNodes,
        });

        const zonesFolderId = `${gId}/zones`;
        const zonesOpen = isOpen(zonesFolderId);
        const linkNodes: TreeItemNode[] = zonesOpen
          ? gt.linked_zones.map((lz) => ({
              id: `${zonesFolderId}/link:${keyOf(lz.zone)}:${lz.view ?? ""}`,
              parentId: zonesFolderId,
              level: 4,
              plainLabel: lz.view !== null ? `${plain(lz.zone)} (${lz.view})` : plain(lz.zone),
              searchText: `${plain(lz.zone)} ${lz.view ?? ""} ${grp.name}`.toLowerCase(),
              label: (
                <span className="tree-label-content">
                  <code className="tree-name">
                    <Data value={lz.zone} />
                  </code>
                  {lz.view !== null && (
                    <>
                      {" "}
                      <Badge tone="neutral">View: {lz.view}</Badge>
                    </>
                  )}
                </span>
              ),
              expandable: false,
              expanded: false,
              payload: { kind: "group-zone-link" as const, groupName: grp.name, link: lz },
              children: [],
            }))
          : [];

        kids.push({
          id: zonesFolderId,
          parentId: gId,
          level: 3,
          plainLabel: `Linked domains (${String(gt.linked_zones.length)})`,
          searchText: `linked domains ${grp.name}`.toLowerCase(),
          label: (
            <span className="tree-label-content">
              <span>Linked domains</span>{" "}
              <span className="tree-meta">({gt.linked_zones.length})</span>
            </span>
          ),
          expandable: gt.linked_zones.length > 0,
          expanded: zonesOpen,
          payload: { kind: "group-zones-folder", group: grp, links: gt.linked_zones },
          children: linkNodes,
        });
      }

      return {
        id: gId,
        parentId: "root:groups",
        level: 2,
        plainLabel: grp.name,
        searchText: `${grp.name} ${plain(grp.description)}`.toLowerCase(),
        label: (
          <span className="tree-label-content">
            <code className="tree-name">{grp.name}</code>
            {grp.disabled && (
              <>
                {" "}
                <Badge tone="warning">Disabled</Badge>
              </>
            )}{" "}
            <span className="tree-meta">
              {grp.rrset_count} {grp.rrset_count === 1 ? "set" : "sets"} · {grp.zone_count}{" "}
              {grp.zone_count === 1 ? "domain" : "domains"}
            </span>
          </span>
        ),
        expandable: true,
        expanded: gOpen,
        loading: loadingNodes.has(gId),
        error: nodeErrors.get(gId),
        payload: { kind: "group", group: grp, groupTree: gt },
        children: kids,
      };
    });

    const allRoots: TreeItemNode[] = [domainsRoot];
    if (showGroupsBranch || data.total_groups > 0) {
      allRoots.push({
        id: "root:groups",
        parentId: null,
        level: 1,
        plainLabel: "Record groups",
        searchText: "record groups",
        label: (
          <span className="tree-label-content">
            <strong>Record groups</strong>{" "}
            <span className="tree-meta">
              {data.total_groups} {data.total_groups === 1 ? "group" : "groups"}
            </span>
          </span>
        ),
        expandable: groupItems.length > 0,
        expanded: isOpen("root:groups"),
        payload: { kind: "root-groups", totalGroups: data.total_groups },
        children: isOpen("root:groups") || filterNeedle !== "" ? groupItems : [],
      });
    }

    const filterTree = (nodes: TreeItemNode[]): TreeItemNode[] => {
      if (filterNeedle === "") return nodes;
      const kept: TreeItemNode[] = [];
      for (const n of nodes) {
        const selfMatch = n.searchText.includes(filterNeedle);
        const filteredKids = filterTree(n.children);
        if (selfMatch || filteredKids.length > 0) {
          kept.push({
            ...n,
            matchedFilter: selfMatch,
            expanded: filteredKids.length > 0 ? true : n.expanded,
            children: filteredKids.length > 0 ? filteredKids : n.children,
          });
        }
      }
      return kept;
    };

    const filteredRoots = filterTree(allRoots);
    const byId = new Map<string, TreeItemNode>();
    const flat: TreeItemNode[] = [];
    const walk = (nodes: TreeItemNode[]) => {
      for (const n of nodes) {
        byId.set(n.id, n);
        flat.push(n);
        if (n.expanded && n.children.length > 0) walk(n.children);
      }
    };
    walk(filteredRoots);

    return { roots: filteredRoots, nodeById: byId, visibleList: flat };
  }, [
    branches,
    expanded,
    filterNeedle,
    groupTrees,
    loadingNodes,
    nodeErrors,
    rootRes.data,
    showGroupsBranch,
    zoneTrees,
  ]);

  const effectiveFocusedId = nodeById.has(focusedId)
    ? focusedId
    : (visibleList[0]?.id ?? "root:domains");
  const effectiveSelectedId = nodeById.has(selectedId)
    ? selectedId
    : (visibleList[0]?.id ?? "root:domains");
  const selectedNode = nodeById.get(effectiveSelectedId);

  const breadcrumb = useMemo(() => {
    const chain: TreeItemNode[] = [];
    let cur = selectedNode;
    while (cur !== undefined) {
      chain.unshift(cur);
      cur = cur.parentId !== null ? nodeById.get(cur.parentId) : undefined;
    }
    return chain;
  }, [nodeById, selectedNode]);

  const focusNode = useCallback((id: string) => {
    setFocusedId(id);
    const el = itemRefs.current.get(id);
    if (el !== undefined) el.focus();
  }, []);

  const expandNode = useCallback(
    (node: TreeItemNode) => {
      if (!node.expandable) return;
      setExpanded((prev) => new Set(prev).add(node.id));
      const { payload } = node;
      if (payload.kind === "zone" && !zoneTrees.has(zoneCacheKey(payload.zone.name, ""))) {
        fetchZoneNode(node.id, payload.zone.name);
      } else if (payload.kind === "view") {
        const vk = payload.view.name;
        if (!branches.has(branchCacheKey(payload.zone.name, vk, ""))) {
          fetchZoneNode(node.id, payload.zone.name, { view: vk });
        }
      } else if (payload.kind === "host" && payload.node.has_children) {
        const vk = payload.viewName ?? "@default";
        if (
          !branches.has(branchCacheKey(payload.zone.name, vk, keyOf(payload.node.relative_name)))
        ) {
          fetchZoneNode(node.id, payload.zone.name, {
            view: vk,
            prefix: payload.node.relative_name,
          });
        }
      } else if (payload.kind === "group") {
        if (!groupTrees.has(payload.group.name)) {
          fetchGroupNode(node.id, payload.group.name);
        }
        // Automatically open Records and Linked domains folders once group expands.
        setExpanded((prev) => {
          const next = new Set(prev);
          next.add(node.id);
          next.add(`${node.id}/records`);
          next.add(`${node.id}/zones`);
          return next;
        });
      } else if (payload.kind === "linked-group") {
        if (!groupTrees.has(payload.groupName)) {
          fetchGroupNode(node.id, payload.groupName);
        }
      }
    },
    [branches, fetchGroupNode, fetchZoneNode, groupTrees, zoneTrees],
  );

  const collapseNode = useCallback(
    (node: TreeItemNode) => {
      abortSubtree(node.id);
      setExpanded((prev) => {
        if (!prev.has(node.id)) return prev;
        const next = new Set(prev);
        next.delete(node.id);
        return next;
      });
    },
    [abortSubtree],
  );

  const triggerLoadMore = useCallback(
    (node: TreeItemNode) => {
      if (node.payload.kind === "load-more-hosts") {
        fetchZoneNode(node.id, node.payload.zone.name, {
          view: node.payload.viewName ?? "@default",
          prefix: node.payload.prefix,
          cursor: node.payload.cursor,
          appendToBranchKey: node.payload.targetBranchKey,
        });
      } else if (node.payload.kind === "load-more-group-records") {
        fetchGroupNode(node.id, node.payload.groupName, node.payload.cursor);
      }
    },
    [fetchGroupNode, fetchZoneNode],
  );

  const handleTreeKeyDown = useCallback(
    (e: KeyboardEvent<HTMLDivElement>, node: TreeItemNode) => {
      const idx = visibleList.findIndex((item) => item.id === node.id);
      if (idx < 0) return;

      switch (e.key) {
        case "ArrowDown": {
          e.preventDefault();
          e.stopPropagation();
          const next = visibleList[idx + 1];
          if (next !== undefined) focusNode(next.id);
          break;
        }
        case "ArrowUp": {
          e.preventDefault();
          e.stopPropagation();
          const prev = visibleList[idx - 1];
          if (prev !== undefined) focusNode(prev.id);
          break;
        }
        case "ArrowRight": {
          e.preventDefault();
          e.stopPropagation();
          if (node.expandable) {
            if (!node.expanded) {
              expandNode(node);
            } else if (node.children.length > 0 && node.children[0] !== undefined) {
              focusNode(node.children[0].id);
            }
          }
          break;
        }
        case "ArrowLeft": {
          e.preventDefault();
          e.stopPropagation();
          if (node.expandable && node.expanded) {
            collapseNode(node);
          } else if (node.parentId !== null) {
            focusNode(node.parentId);
          }
          break;
        }
        case "Home": {
          e.preventDefault();
          e.stopPropagation();
          const first = visibleList[0];
          if (first !== undefined) focusNode(first.id);
          break;
        }
        case "End": {
          e.preventDefault();
          e.stopPropagation();
          const last = visibleList[visibleList.length - 1];
          if (last !== undefined) focusNode(last.id);
          break;
        }
        case "Enter":
        case " ": {
          e.preventDefault();
          e.stopPropagation();
          setSelectedId(node.id);
          setFocusedId(node.id);
          if (
            node.payload.kind === "load-more-hosts" ||
            node.payload.kind === "load-more-group-records"
          ) {
            triggerLoadMore(node);
            return;
          }
          if (e.key === "Enter" && node.expandable && !node.expanded) {
            expandNode(node);
          }
          break;
        }
        default:
          break;
      }
    },
    [collapseNode, expandNode, focusNode, triggerLoadMore, visibleList],
  );

  const renderTreeItems = (items: TreeItemNode[]) =>
    items.map((node, index) => (
      <li key={node.id} role="none" className="tree-item">
        <div
          ref={(el) => {
            if (el === null) itemRefs.current.delete(node.id);
            else itemRefs.current.set(node.id, el);
          }}
          role="treeitem"
          aria-level={node.level}
          aria-setsize={items.length}
          aria-posinset={index + 1}
          aria-selected={effectiveSelectedId === node.id}
          aria-expanded={node.expandable ? node.expanded : undefined}
          tabIndex={effectiveFocusedId === node.id ? 0 : -1}
          className="tree-row"
          data-selected={effectiveSelectedId === node.id ? "true" : undefined}
          data-match={node.matchedFilter ? "true" : undefined}
          onKeyDown={(e) => {
            handleTreeKeyDown(e, node);
          }}
          onClick={(e) => {
            e.stopPropagation();
            setSelectedId(node.id);
            focusNode(node.id);
            if (
              node.payload.kind === "load-more-hosts" ||
              node.payload.kind === "load-more-group-records"
            ) {
              triggerLoadMore(node);
              return;
            }
            if (node.expandable) {
              if (node.expanded) collapseNode(node);
              else expandNode(node);
            }
          }}
        >
          <span className="tree-chevron" aria-hidden="true">
            <svg className="icon tree-chevron-icon" viewBox="0 0 16 16" aria-hidden="true">
              {node.expandable ? (
                <path d={node.expanded ? "M4 6l4 4 4-4" : "M6 4l4 4-4 4"} />
              ) : (
                <circle cx="8" cy="8" r="1.5" />
              )}
            </svg>
          </span>
          {node.label}
          {node.loading && (
            <>
              {" "}
              <span className="tree-status muted" role="status">
                Loading…
              </span>
            </>
          )}
          {node.error !== undefined && (
            <>
              {" "}
              <span className="tree-status tree-error">Failed to load</span>
            </>
          )}
        </div>
        {node.expandable && node.expanded && node.children.length > 0 && (
          <ul role="group" className="tree-group">
            {renderTreeItems(node.children)}
          </ul>
        )}
      </li>
    ));

  return (
    <Page
      title="Domain tree"
      actions={
        <>
          <div className="view-switch" role="group" aria-label="Zones view">
            <Button
              small
              look="plain"
              aria-pressed={false}
              onPress={() => {
                writeZonesViewPreference("list");
                void navigate("/zones");
              }}
            >
              List
            </Button>
            <Button
              small
              look="primary"
              aria-pressed={true}
              onPress={() => {
                writeZonesViewPreference("tree");
              }}
            >
              Tree
            </Button>
          </div>
          {canCreate && (
            <>
              <Link className="button button-primary" to="/zones/new">
                New zone
              </Link>
              <Link className="button button-plain" to="/zones/new-reverse">
                New reverse zone
              </Link>
            </>
          )}
        </>
      }
    >
      <div className="toolbar">
        <div className="toolbar-filters" role="search" aria-label="Filter domain tree">
          <TextField
            type="search"
            code
            label="Filter tree"
            placeholder="TLD, domain, host, or group"
            value={filterText}
            onChange={setFilterText}
          />
          <Checkbox
            label="Include disabled"
            checked={includeDisabled}
            onChange={toggleIncludeDisabled}
          />
        </div>
        {filterText !== "" && (
          <Button
            small
            look="quiet"
            onPress={() => {
              setFilterText("");
            }}
          >
            Clear filter
          </Button>
        )}
      </div>

      {rootRes.error !== undefined && !rootRes.loading && (
        <LoadError what="domain tree" error={rootRes.error} onRetry={rootRes.reload} />
      )}
      {rootRes.data === undefined && rootRes.loading && <Loading what="domain tree" />}

      {rootRes.data?.total_zones === 0 && rootRes.data.total_groups === 0 && (
        <div className="empty">
          {canCreate ? (
            <p>
              There are no zones or record groups yet.{" "}
              <Link to="/zones/new">Create the first zone</Link>.
            </p>
          ) : (
            <p>No zone or record group was assigned to your account yet.</p>
          )}
        </div>
      )}

      {rootRes.data !== undefined &&
        (rootRes.data.total_zones > 0 || rootRes.data.total_groups > 0) && (
          <div className="tree-layout">
            <section className="card tree-pane" aria-label="Domain hierarchy">
              {roots.length === 0 ? (
                <div className="empty">
                  <p>
                    No tree entry matches{" "}
                    <code>
                      <Data value={filterText} />
                    </code>
                    .
                  </p>
                </div>
              ) : (
                <ul role="tree" aria-label="Domain tree" className="tree-list">
                  {renderTreeItems(roots)}
                </ul>
              )}
            </section>

            <aside className="card tree-inspector" aria-label="Selected node details">
              {breadcrumb.length > 0 && (
                <nav className="tree-breadcrumb" aria-label="Selected path">
                  <ol>
                    {breadcrumb.map((crumb, i) => (
                      <li key={crumb.id} className="tree-crumb">
                        {i > 0 && (
                          <svg
                            className="icon tree-crumb-sep"
                            viewBox="0 0 16 16"
                            aria-hidden="true"
                          >
                            <path d="M6 4l4 4-4 4" />
                          </svg>
                        )}
                        {i === breadcrumb.length - 1 ? (
                          <span aria-current="location" className="code">
                            {crumb.plainLabel}
                          </span>
                        ) : (
                          <Button
                            small
                            look="quiet"
                            onPress={() => {
                              setSelectedId(crumb.id);
                              focusNode(crumb.id);
                            }}
                          >
                            {crumb.plainLabel}
                          </Button>
                        )}
                      </li>
                    ))}
                  </ol>
                </nav>
              )}

              {selectedNode !== undefined ? (
                <TreeInspector
                  node={selectedNode}
                  onRetry={() => {
                    if (
                      selectedNode.payload.kind === "load-more-hosts" ||
                      selectedNode.payload.kind === "load-more-group-records"
                    ) {
                      triggerLoadMore(selectedNode);
                    } else {
                      expandNode(selectedNode);
                    }
                  }}
                  onLoadMoreHosts={(zone, viewName, prefix, cursor, targetBranchKey) => {
                    fetchZoneNode(`${selectedNode.id}/more`, zone.name, {
                      view: viewName ?? "@default",
                      prefix,
                      cursor,
                      appendToBranchKey: targetBranchKey,
                    });
                  }}
                />
              ) : (
                <p className="muted">
                  Select a node in the tree to inspect its details and actions.
                </p>
              )}
            </aside>
          </div>
        )}
    </Page>
  );
}

function TreeInspector({
  node,
  onRetry,
  onLoadMoreHosts,
}: {
  node: TreeItemNode;
  onRetry: () => void;
  onLoadMoreHosts: (
    zone: TreeZoneLeaf,
    viewName: string | null,
    prefix: AnyText | undefined,
    cursor: string,
    targetBranchKey: string,
  ) => void;
}) {
  const { payload } = node;

  const errorBanner =
    node.error !== undefined ? (
      <Notice tone="danger" alert title="Could not expand node">
        <p>
          <Data sentence value={errorMessage(node.error)} />
        </p>
        <Button small onPress={onRetry}>
          Try again
        </Button>
      </Notice>
    ) : null;

  switch (payload.kind) {
    case "root-domains":
      return (
        <div className="stack">
          <h2>DNS Domains</h2>
          <p>
            {payload.totalZones} visible {payload.totalZones === 1 ? "zone" : "zones"} grouped by
            TLD and nested subzones. Expand a TLD and zone to inspect views, hosts, record sets,
            linked record groups, and <code>$GENERATE</code> rules.
          </p>
          <div className="row">
            <Link className="button button-primary" to="/zones">
              Open full view
            </Link>
            <Link className="button button-plain" to="/search">
              Search all records
            </Link>
          </div>
        </div>
      );

    case "root-groups":
      return (
        <div className="stack">
          <h2>Record groups</h2>
          <p>
            {payload.totalGroups} visible{" "}
            {payload.totalGroups === 1 ? "record group" : "record groups"}. Expand a group to view
            its records and visible linked domains.
          </p>
          <div className="row">
            <Link className="button button-primary" to="/record-groups">
              Open full view
            </Link>
          </div>
        </div>
      );

    case "tld":
      return (
        <div className="stack">
          <h2 className="code">
            .<Data value={payload.tld.tld} />
          </h2>
          <p>
            {payload.tld.zone_count} visible {payload.tld.zone_count === 1 ? "zone" : "zones"} under
            this top-level domain.
          </p>
          <ul className="resource-links">
            {payload.tld.zones.slice(0, 12).map((z) => (
              <li key={keyOf(z.name)}>
                <Link className="code" to={zonePath(z.name)}>
                  <Data value={z.name} />
                </Link>
              </li>
            ))}
          </ul>
        </div>
      );

    case "zone": {
      const { zone, zoneTree } = payload;
      return (
        <div className="stack">
          {errorBanner}
          <h2 className="code">
            <Data value={zone.name} />
          </h2>
          <div className="row">
            {zone.kind !== "primary" && <Badge tone="neutral">{kindLabels[zone.kind]}</Badge>}
            <DnssecBadge state={zone.dnssec} />
            {zone.disabled && <Badge tone="warning">Disabled</Badge>}
            {zone.tenant_id !== null && zone.tenant_id !== "" && (
              <Badge tone="info">{zone.tenant_id}</Badge>
            )}
          </div>
          <dl className="pairs">
            <div>
              <dt>Your role</dt>
              <dd>{zone.role}</dd>
            </div>
            <div>
              <dt>Record sets</dt>
              <dd>{zone.rrset_count}</dd>
            </div>
            <div>
              <dt>$GENERATE rules</dt>
              <dd>{zone.generate_rule_count}</dd>
            </div>
            {zone.accessible_views.length > 0 && (
              <div>
                <dt>Named views</dt>
                <dd className="code">{zone.accessible_views.join(", ")}</dd>
              </div>
            )}
            {zone.record_groups.length > 0 && (
              <div>
                <dt>Record groups</dt>
                <dd className="row">
                  {zone.record_groups.map((g) => (
                    <Link key={g} className="code" to={groupPath(g)}>
                      <Badge tone="info">{g}</Badge>
                    </Link>
                  ))}
                </dd>
              </div>
            )}
          </dl>
          <div className="row">
            <Link className="button button-primary" to={zonePath(zone.name)}>
              Open full view
            </Link>
            {zone.kind === "primary" &&
              (zone.generate_rule_count > 0 || (zoneTree?.generate_rule_count ?? 0) > 0) && (
                <Link className="button button-plain" to={generateRuleHref(zone.name)}>
                  Manage $GENERATE rules
                </Link>
              )}
            <Link className="button button-plain" to={zonePath(zone.name, "dnssec")}>
              DNSSEC
            </Link>
          </div>
        </div>
      );
    }

    case "view": {
      const { zone, view } = payload;
      const href = view.is_default
        ? zonePath(zone.name)
        : `${zonePath(zone.name)}?view=${encodeURIComponent(view.name)}`;
      return (
        <div className="stack">
          {errorBanner}
          <h2>
            {view.is_default ? "Default view" : `View ${view.name}`} —{" "}
            <code className="code">
              <Data value={zone.name} />
            </code>
          </h2>
          <dl className="pairs">
            <div>
              <dt>Role</dt>
              <dd>{view.role}</dd>
            </div>
            {view.priority !== undefined && (
              <div>
                <dt>Priority</dt>
                <dd>{view.priority}</dd>
              </div>
            )}
            <div>
              <dt>Record sets</dt>
              <dd>{view.rrset_count}</dd>
            </div>
            <div>
              <dt>$GENERATE rules</dt>
              <dd>{view.generate_rule_count}</dd>
            </div>
            {view.record_groups.length > 0 && (
              <div>
                <dt>Record groups</dt>
                <dd className="row">
                  {view.record_groups.map((g) => (
                    <Link key={g} className="code" to={groupPath(g)}>
                      <Badge tone="info">{g}</Badge>
                    </Link>
                  ))}
                </dd>
              </div>
            )}
          </dl>
          <div className="row">
            <Link className="button button-primary" to={href}>
              Open full view
            </Link>
            {view.generate_rule_count > 0 && (
              <Link
                className="button button-plain"
                to={generateRuleHref(zone.name, { view: view.is_default ? null : view.name })}
              >
                Manage $GENERATE rules
              </Link>
            )}
          </div>
        </div>
      );
    }

    case "host": {
      const { zone, viewName, node: host, branch } = payload;
      const viewKey = viewName ?? "@default";
      const nextCur = branch?.next_cursor ?? host.next_cursor;
      return (
        <div className="stack">
          {errorBanner}
          <h2 className="code">
            <Data value={host.fqdn} />
          </h2>
          <dl className="pairs">
            <div>
              <dt>Relative name</dt>
              <dd className="code">
                <Data value={host.relative_name} />
              </dd>
            </div>
            <div>
              <dt>Subtree record sets</dt>
              <dd>
                {host.rrset_count} ({host.own_rrset_count} direct, {host.group_rrset_count} from
                groups)
              </dd>
            </div>
            {host.has_children && (
              <div>
                <dt>Subdomains</dt>
                <dd>{host.child_count}</dd>
              </div>
            )}
          </dl>
          {host.records.length > 0 && (
            <ul className="stack-tight">
              {host.records.map((rr, i) => (
                <li key={`${rr.type}-${rr.origin}-${String(i)}`} className="row">
                  <Link
                    className="code"
                    to={zoneRecordHref(zone.name, host.relative_name, rr.type, viewName)}
                  >
                    {rr.type}
                  </Link>
                  <span className="muted">TTL {rr.ttl}s</span>
                  {rr.origin === "group" && rr.source_group !== null && (
                    <Link to={groupRecordHref(rr.source_group, host.relative_name, rr.type)}>
                      <Badge tone="info">Group: {rr.source_group}</Badge>
                    </Link>
                  )}
                  {rr.preview[0] !== undefined && (
                    <code className="code">
                      <Data value={rr.preview[0]} />
                    </code>
                  )}
                </li>
              ))}
            </ul>
          )}
          <div className="row">
            <Link
              className="button button-primary"
              to={zoneHostHref(zone.name, host.relative_name, viewName)}
            >
              Open full view
            </Link>
            {nextCur !== null && (
              <Button
                small
                onPress={() => {
                  onLoadMoreHosts(
                    zone,
                    viewName,
                    host.relative_name,
                    nextCur,
                    branchCacheKey(zone.name, viewKey, keyOf(host.relative_name)),
                  );
                }}
              >
                Load more children
              </Button>
            )}
          </div>
        </div>
      );
    }

    case "rrset": {
      const { zone, viewName, relativeName, fqdn, rrset } = payload;
      return (
        <div className="stack">
          <h2 className="code">
            <Data value={fqdn} /> <Badge tone="neutral">{rrset.type}</Badge>
          </h2>
          <div className="row">
            {rrset.origin === "direct" && <Badge tone="neutral">Direct</Badge>}
            {rrset.origin === "group" && rrset.source_group !== null && (
              <Link to={groupRecordHref(rrset.source_group, relativeName, rrset.type)}>
                <Badge tone="info">Group: {rrset.source_group}</Badge>
              </Link>
            )}
            {rrset.origin === "template" && <Badge tone="neutral">Template</Badge>}
            {rrset.overridden && <Badge tone="neutral">Overridden</Badge>}
            {rrset.disabled ? (
              <Badge tone="warning">Disabled</Badge>
            ) : rrset.active ? (
              <Badge tone="ok">Active</Badge>
            ) : (
              <Badge tone="warning">Inactive</Badge>
            )}
          </div>
          <dl className="pairs">
            <div>
              <dt>Zone</dt>
              <dd className="code">
                <Data value={zone.name} />
              </dd>
            </div>
            <div>
              <dt>View</dt>
              <dd>{viewName ?? "Default"}</dd>
            </div>
            <div>
              <dt>TTL</dt>
              <dd className="code">{rrset.ttl}s</dd>
            </div>
            <div>
              <dt>Values ({rrset.record_count})</dt>
              <dd>
                <ul className="code-list">
                  {rrset.preview.map((v, i) => (
                    <li key={i}>
                      <Data value={v} />
                    </li>
                  ))}
                </ul>
              </dd>
            </div>
          </dl>
          <div className="row">
            <Link
              className="button button-primary"
              to={zoneRecordHref(zone.name, relativeName, rrset.type, viewName)}
            >
              Open full view
            </Link>
            {rrset.origin === "group" && rrset.source_group !== null && (
              <Link
                className="button button-plain"
                to={groupRecordHref(rrset.source_group, relativeName, rrset.type)}
              >
                Open group record
              </Link>
            )}
          </div>
        </div>
      );
    }

    case "generate":
      return (
        <div className="stack">
          <h2>
            Dynamic <code>$GENERATE</code> rules
          </h2>
          <p>
            {payload.count} active {payload.count === 1 ? "rule" : "rules"} on{" "}
            <code className="code">
              <Data value={payload.zone.name} />
            </code>
            {payload.viewName !== null && ` (view ${payload.viewName})`}.
          </p>
          <div className="row">
            <Link
              className="button button-primary"
              to={generateRuleHref(payload.zone.name, { view: payload.viewName })}
            >
              Open full view
            </Link>
          </div>
        </div>
      );

    case "linked-groups-folder":
      return (
        <div className="stack">
          <h2>Linked record groups</h2>
          <p>
            Groups attached to{" "}
            <code className="code">
              <Data value={payload.zone.name} />
            </code>
            {payload.viewName !== null && ` (view ${payload.viewName})`} in priority order:
          </p>
          <ol className="resource-links">
            {payload.groups.map((g) => (
              <li key={g}>
                <Link className="code" to={groupPath(g)}>
                  {g}
                </Link>
              </li>
            ))}
          </ol>
        </div>
      );

    case "linked-group":
      return (
        <div className="stack">
          {errorBanner}
          <h2 className="code">{payload.groupName}</h2>
          <p>
            Attached to{" "}
            <code className="code">
              <Data value={payload.zone.name} />
            </code>
            {payload.viewName !== null && ` (view ${payload.viewName})`}.
          </p>
          <div className="row">
            <Link className="button button-primary" to={groupPath(payload.groupName)}>
              Open full view
            </Link>
          </div>
        </div>
      );

    case "group":
      return (
        <div className="stack">
          {errorBanner}
          <h2 className="code">{payload.group.name}</h2>
          {raw(payload.group.description) !== raw("") && (
            <p>
              <Data value={payload.group.description} />
            </p>
          )}
          <div className="row">
            {payload.group.disabled && <Badge tone="warning">Disabled</Badge>}
            {payload.group.role !== undefined && <Badge tone="neutral">{payload.group.role}</Badge>}
            {payload.group.tenant_id !== null && payload.group.tenant_id !== "" && (
              <Badge tone="info">{payload.group.tenant_id}</Badge>
            )}
          </div>
          <dl className="pairs">
            <div>
              <dt>Record sets</dt>
              <dd>{payload.group.rrset_count}</dd>
            </div>
            <div>
              <dt>Visible linked domains</dt>
              <dd>{payload.group.zone_count}</dd>
            </div>
          </dl>
          <div className="row">
            <Link className="button button-primary" to={groupPath(payload.group.name)}>
              Open full view
            </Link>
            <Link className="button button-plain" to={groupPath(payload.group.name, "zones")}>
              Linked zones
            </Link>
          </div>
        </div>
      );

    case "group-records-folder":
      return (
        <div className="stack">
          <h2>Records in {payload.group.name}</h2>
          <p>
            {payload.totalRecords} relative{" "}
            {payload.totalRecords === 1 ? "record set" : "record sets"} defined in this group.
          </p>
          <div className="row">
            <Link className="button button-primary" to={groupPath(payload.group.name)}>
              Open full view
            </Link>
          </div>
        </div>
      );

    case "group-record":
      return (
        <div className="stack">
          <h2 className="code">
            <Data value={payload.record.name} /> <Badge tone="neutral">{payload.record.type}</Badge>
          </h2>
          <dl className="pairs">
            <div>
              <dt>Record group</dt>
              <dd className="code">{payload.groupName}</dd>
            </div>
            <div>
              <dt>TTL</dt>
              <dd className="code">{payload.record.ttl}s</dd>
            </div>
            <div>
              <dt>Values</dt>
              <dd>
                <ul className="code-list">
                  {payload.record.records.map((r, i) => (
                    <li key={i}>
                      <Data value={r} />
                    </li>
                  ))}
                </ul>
              </dd>
            </div>
          </dl>
          <div className="row">
            <Link
              className="button button-primary"
              to={groupRecordHref(payload.groupName, payload.record.name, payload.record.type)}
            >
              Open full view
            </Link>
          </div>
        </div>
      );

    case "group-zones-folder":
      return (
        <div className="stack">
          <h2>Linked domains for {payload.group.name}</h2>
          {payload.links.length === 0 ? (
            <p className="muted">No visible domains are linked to this record group.</p>
          ) : (
            <ul className="resource-links">
              {payload.links.map((lz) => (
                <li key={`${keyOf(lz.zone)}:${lz.view ?? ""}`}>
                  <Link
                    className="code"
                    to={
                      lz.view !== null
                        ? `${zonePath(lz.zone)}?view=${encodeURIComponent(lz.view)}`
                        : zonePath(lz.zone)
                    }
                  >
                    <Data value={lz.zone} />
                    {lz.view !== null && ` (${lz.view})`}
                  </Link>
                </li>
              ))}
            </ul>
          )}
          <div className="row">
            <Link className="button button-primary" to={groupPath(payload.group.name, "zones")}>
              Open full view
            </Link>
          </div>
        </div>
      );

    case "group-zone-link": {
      const { link } = payload;
      const href =
        link.view !== null
          ? `${zonePath(link.zone)}?view=${encodeURIComponent(link.view)}`
          : zonePath(link.zone);
      return (
        <div className="stack">
          <h2 className="code">
            <Data value={link.zone} />
          </h2>
          <dl className="pairs">
            <div>
              <dt>View</dt>
              <dd>{link.view ?? "Default"}</dd>
            </div>
            <div>
              <dt>Priority position</dt>
              <dd>{link.position}</dd>
            </div>
          </dl>
          <div className="row">
            <Link className="button button-primary" to={href}>
              Open full view
            </Link>
          </div>
        </div>
      );
    }

    case "load-more-hosts":
    case "load-more-group-records":
      return (
        <div className="stack">
          {errorBanner}
          <p>Press Enter or click the node to load the next page of children.</p>
        </div>
      );
  }
}
