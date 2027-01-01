import { memo, useCallback, useEffect, useMemo, useRef, useState, type Ref } from "react";
import { Link, useSearchParams } from "react-router";
import { CERT_ELIGIBLE_RECORD_TYPES, isReverseZoneName } from "../../api/algorithms";
import { api, ApiError, errorMessage, isStale, mayBeDone } from "../../api/client";
import { isProblem } from "../../api/problem";
import type { RRset, ZoneCertificate } from "../../api/types";
import { absolute, displayName } from "../../dns/names";
import {
  allRecordTypes,
  canonicalType,
  describeTtl,
  filterTypeError,
  ttlError,
  viewForbiddenTypes,
} from "../../dns/records";
import { useListPagination, usePaginated } from "../../hooks/useListPagination";
import { useResource } from "../../hooks/useResource";
import { effectiveViewRole } from "../../layout/access";
import { LoadError, Loading } from "../../ui/Async";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { CertStatusBadge, certStatusLabel } from "../../ui/CertStatusBadge";
import { Data, DataList } from "../../ui/Data";
import { Dialog } from "../../ui/Dialog";
import { Diff } from "../../ui/Diff";
import { Checkbox, SelectField, TextField } from "../../ui/fields";
import { Notice } from "../../ui/Notice";
import { followPending } from "../../layout/bars";
import { ServerState } from "../../layout/StatusBanner";
import { useNotify } from "../../ui/notifications";
import { PaginationBar } from "../../ui/PaginationBar";
import { SearchField } from "../../ui/SearchField";
import { useUnsaved } from "../../ui/unsaved";
import { Cell, HeaderCell, Row, Table } from "../../ui/Table";
import { Time } from "../../ui/Timestamp";
import { VirtualRows } from "../../ui/VirtualList";
import { keyOf, plain, raw, untrusted, type AnyText, type Untrusted } from "../../untrusted";
import { GroupWarningsNotice } from "../groups/GroupWarningsNotice";
import { parseHighlightParam } from "../navigationLinks";
import { useZone } from "./context";
import { alreadyThere, draftKey, openConflict, setAfter, toChange, type Draft } from "./drafts";
import { OnlyReads } from "./OnlyReads";
import { zonePath } from "./path";
import { RecordDialog, type OverrideSeed } from "./RecordDialog";
import { ChangeBadge, reactivated, ReviewDialog } from "./ReviewDialog";

/** Whether the API accepts deleting the set: a zone always keeps its SOA and NS records. */
function canDelete(set: { name: Untrusted; type: string }, namedView: boolean): boolean {
  if (namedView) return true;
  return !(raw(set.name) === raw("@") && (set.type === "SOA" || set.type === "NS"));
}

/** Where the edition of a set starts. */
const unchanged = (set: RRset): Draft => ({
  name: set.name,
  type: set.type,
  base: set,
  value: { ttl: set.ttl, records: set.records },
});

const deletion = (set: RRset, draft: Draft | undefined): Draft => ({
  name: set.name,
  type: set.type,
  base: draft?.base ?? set,
  value: null,
});

const CUSTOM_FILTER_TYPE = "__custom__";

function rowKeyOf(set: RRset, ownDirect: boolean): string {
  const key = draftKey(set);
  if (ownDirect) return key;
  return `${key}:${set.origin ?? "default"}:${set.source_group ?? ""}:${set.overridden ? "1" : "0"}`;
}

/** Fetches the keys of record sets stored directly in a named view (excluding Default-view fallbacks). */
async function fetchViewDirectKeys(
  zone: Untrusted,
  view: string,
  signal: AbortSignal,
): Promise<ReadonlySet<string>> {
  const keys = new Set<string>();
  let cursor: string | null = null;
  for (let page = 0; page < 100; page++) {
    const res = await api.rrsets(zone, { view, includeInherited: false }, cursor, signal);
    for (const item of res.items) {
      keys.add(draftKey(item));
    }
    if (res.next_cursor === null) break;
    cursor = res.next_cursor;
  }
  return keys;
}

/** Records of a zone, with filters. Changes wait on the screen and are saved as one batch. */
export function RecordsPage() {
  const {
    zone,
    reload,
    drafts,
    draftView,
    syncView,
    discardDrafts,
    hasDefaultView,
    firstAllowedView,
  } = useZone();
  const notify = useNotify();
  const [params, setParams] = useSearchParams();
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  const [editing, setEditing] = useState<{
    draft: Draft | undefined;
    overrideSeed?: OverrideSeed | undefined;
    mergedFrom?: readonly AnyText[] | undefined;
  }>();
  const [loadingEditKey, setLoadingEditKey] = useState<string>();
  const [editLoadError, setEditLoadError] = useState<unknown>();
  const editFetchRef = useRef<AbortController | null>(null);
  const [reviewing, setReviewing] = useState(false);
  const [bulkTtl, setBulkTtl] = useState(false);
  const [customFilterOpen, setCustomFilterOpen] = useState(false);
  const [customFilterValue, setCustomFilterValue] = useState("");
  const [customFilterError, setCustomFilterError] = useState<string>();
  const [inheritedFallback, setInheritedFallback] = useState(false);
  const [consumedOverride, setConsumedOverride] = useState("");
  const rawView = (params.get("view") ?? "").trim();
  const view = !hasDefaultView && rawView === "" ? firstAllowedView : rawView;
  useEffect(() => {
    if (!hasDefaultView && rawView === "" && firstAllowedView !== "") {
      setParams(
        (previous) => {
          const next = new URLSearchParams(previous);
          next.set("view", firstAllowedView);
          return next;
        },
        { replace: true },
      );
    }
  }, [hasDefaultView, rawView, firstAllowedView, setParams]);
  const [shownView, setShownView] = useState(view);
  if (shownView !== view) {
    setShownView(view);
    setSelected(new Set());
    setEditing(undefined);
    setLoadingEditKey(undefined);
    setEditLoadError(undefined);
    setReviewing(false);
    setBulkTtl(false);
    setCustomFilterOpen(false);
    setCustomFilterValue("");
    setCustomFilterError(undefined);
    setInheritedFallback(false);
  }
  useEffect(() => {
    return () => {
      editFetchRef.current?.abort();
      editFetchRef.current = null;
    };
  }, [view]);
  const namedView = view !== "";
  const name = (params.get("name") ?? "").trim();
  const type = canonicalType(params.get("type") ?? "");
  const inactive = params.get("inactive") === "true";
  const inheritedParam = params.get("inherited");
  const originParam = params.get("origin") ?? "";
  const overrideNameParam = (params.get("override_name") ?? "").trim();
  const overrideTypeParam = canonicalType(params.get("override_type") ?? "");
  const overrideTtlParam = params.get("override_ttl");
  const overrideValueParam = params.get("override_value");
  const rawHighlight = params.get("highlight");
  const highlight = useMemo(() => parseHighlightParam(rawHighlight), [rawHighlight]);
  const highlightKey = highlight !== undefined ? draftKey(highlight) : "";
  const { page, perPage, setPage, setPerPage } = useListPagination("records", 100);
  const highlightedRowRef = useRef<HTMLTableRowElement | null>(null);
  const autoLocatedRef = useRef("");
  const scrolledHighlightRef = useRef("");

  const viewsResource = useResource(`views/${keyOf(zone.name)}`, (signal) =>
    api.listViews(zone.name, signal),
  );
  const canLoadRecordCerts =
    zone.kind === "primary" &&
    !namedView &&
    hasDefaultView &&
    !isReverseZoneName(plain(zone.name)) &&
    (zone.dns01_enabled === true ||
      (zone.certificate_status !== undefined && zone.certificate_status !== null));
  const recordCertsResource = useResource(
    canLoadRecordCerts
      ? `zone-certs-records/${keyOf(zone.name)}/${String(drafts.saves)}`
      : "zone-certs-records/none",
    (signal) =>
      canLoadRecordCerts
        ? api
            .listZoneCertificates(zone.name, { perPage: "all" }, signal)
            .catch((error: unknown) => {
              if (error instanceof ApiError && (error.status === 403 || error.status === 404)) {
                return { items: [] as ZoneCertificate[], next_cursor: null };
              }
              throw error;
            })
        : Promise.resolve({ items: [] as ZoneCertificate[], next_cursor: null }),
  );
  const recordCertByFqdn = useMemo(() => {
    const map = new Map<string, ZoneCertificate>();
    for (const c of recordCertsResource.data?.items ?? []) {
      if (c.scope === "record" && c.record_name) {
        map.set(plain(c.record_name).toLowerCase().replace(/\.$/, ""), c);
      }
    }
    return map;
  }, [recordCertsResource.data]);
  const namedViews = viewsResource.data
    ? [...viewsResource.data.items].sort(
        (a, b) => a.priority - b.priority || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0),
      )
    : [];
  const activeViewInfo = namedView ? namedViews.find((v) => v.name === view) : undefined;
  const activeRole = effectiveViewRole(zone, view, activeViewInfo?.role);
  const canEdit =
    zone.kind === "primary" && (activeRole === "editor" || activeRole === "zone_admin");
  const noAccessibleViews = !hasDefaultView && view === "";
  const viewHasGroups = (activeViewInfo?.record_groups?.length ?? 0) > 0;
  const canShowInherited = hasDefaultView || viewHasGroups;
  const showInherited =
    !noAccessibleViews &&
    canShowInherited &&
    !inheritedFallback &&
    !inactive &&
    (inheritedParam === "true"
      ? true
      : inheritedParam === "false"
        ? false
        : (!namedView && hasDefaultView) || viewHasGroups);

  const hasUnsaved = drafts.list.length > 0 || drafts.undone > 0 || drafts.saving;
  const draftsMatch = draftView === view;

  useEffect(() => {
    if (!hasUnsaved) syncView(view);
  }, [hasUnsaved, syncView, view]);

  const pages = usePaginated(
    noAccessibleViews
      ? `rrsets/${keyOf(zone.name)}/no-accessible-views`
      : `rrsets/${keyOf(zone.name)}/${keyOf(view)}/${type}/${String(inactive)}/${String(showInherited)}/${name}/${String(page)}/${String(perPage)}`,
    (signal) =>
      noAccessibleViews
        ? Promise.resolve({ items: [], next_cursor: null, total_count: 0 })
        : api
            .listRRsets(
              zone.name,
              {
                search: name,
                type,
                inactive,
                ...(namedView ? { view } : {}),
                ...(showInherited ? { includeInherited: true } : {}),
              },
              perPage === "all" ? { perPage: "all" } : { page, perPage },
              signal,
            )
            .catch((error: unknown) => {
              if (
                showInherited &&
                error instanceof ApiError &&
                (isProblem(error.problem, "forbidden") ||
                  isProblem(error.problem, "credential_not_accepted"))
              ) {
                setInheritedFallback(true);
              }
              throw error;
            }),
    drafts.saves,
  );

  const needViewDirectKeys = namedView && showInherited && hasDefaultView;
  const viewDirectKeysResource = useResource(
    needViewDirectKeys
      ? `view-direct-keys/${keyOf(zone.name)}/${keyOf(view)}/${String(drafts.saves)}`
      : "view-direct-keys/none",
    (signal) =>
      needViewDirectKeys
        ? fetchViewDirectKeys(zone.name, view, signal)
        : Promise.resolve<ReadonlySet<string>>(new Set()),
  );
  const viewDirectKeys = viewDirectKeysResource.data;

  const isOwnDirect = useCallback(
    (set: RRset): boolean => {
      if (set.overridden === true) return false;
      if (set.origin !== undefined && set.origin !== "direct") return false;
      if (needViewDirectKeys) {
        return viewDirectKeys?.has(draftKey(set)) ?? false;
      }
      return true;
    },
    [needViewDirectKeys, viewDirectKeys],
  );

  const isFromDefaultView = useCallback(
    (set: RRset): boolean =>
      needViewDirectKeys &&
      (set.origin === undefined || set.origin === "direct") &&
      !isOwnDirect(set),
    [needViewDirectKeys, isOwnDirect],
  );

  const missingView =
    namedView &&
    pages.error instanceof ApiError &&
    (pages.error.status === 404 || pages.error.status === 400);

  /** Whether the list has a set that was just saved. The names of a zone are in small letters. */
  const shows = (set: RRset) =>
    (type === "" || set.type === type) &&
    !inactive &&
    keyOf(set.name).includes(keyOf(name.toLowerCase()));
  const listComplete =
    perPage === "all" ? !pages.truncated : pages.totalPages <= 1 || page >= pages.totalPages;
  const allItems =
    pages.items &&
    (draftsMatch
      ? drafts.current(pages.items, pages.at, shows, listComplete, isOwnDirect)
      : pages.items);
  const directKeys = useMemo(
    () => new Set((allItems ?? []).filter(isOwnDirect).map(draftKey)),
    [allItems, isOwnDirect],
  );
  const items = useMemo(() => {
    if (allItems === undefined) return undefined;
    if (!showInherited || originParam === "") return allItems;
    if (originParam === "direct") return allItems.filter(isOwnDirect);
    if (originParam === "inherited") return allItems.filter((s) => !isOwnDirect(s));
    return allItems;
  }, [allItems, showInherited, originParam, isOwnDirect]);

  const highlightedIndex = useMemo(() => {
    if (items === undefined || highlightKey === "") return -1;
    const directIdx = items.findIndex((s) => isOwnDirect(s) && draftKey(s) === highlightKey);
    if (directIdx >= 0) return directIdx;
    return items.findIndex((s) => draftKey(s) === highlightKey);
  }, [items, highlightKey, isOwnDirect]);
  const highlightedSet = highlightedIndex >= 0 ? items?.[highlightedIndex] : undefined;

  // Auto-locate a deep-linked ?highlight=<name>:<type> record if it is not on the current page.
  useEffect(() => {
    if (highlight === undefined || pages.loading || items === undefined || highlightedIndex >= 0) {
      return;
    }
    const token = `${keyOf(zone.name)}\0${view}\0${rawHighlight ?? ""}\0${String(showInherited)}\0${name}`;
    if (autoLocatedRef.current === token) return;
    autoLocatedRef.current = token;
    if (canShowInherited && !showInherited && inheritedParam === null) {
      setParams(
        (previous) => {
          const next = new URLSearchParams(previous);
          next.set("inherited", "true");
          next.delete("page");
          return next;
        },
        { replace: true },
      );
      return;
    }
    if (name === "" && (pages.totalPages > 1 || page > 1 || pages.truncated)) {
      setParams(
        (previous) => {
          const next = new URLSearchParams(previous);
          next.set("name", highlight.name);
          next.delete("page");
          return next;
        },
        { replace: true },
      );
    }
  }, [
    canShowInherited,
    highlight,
    highlightedIndex,
    inheritedParam,
    items,
    name,
    page,
    pages.loading,
    pages.totalPages,
    pages.truncated,
    rawHighlight,
    setParams,
    showInherited,
    view,
    zone.name,
  ]);

  useEffect(() => {
    if (highlightedIndex < 0 || highlightedRowRef.current === null) return;
    const token = `${keyOf(zone.name)}\0${view}\0${rawHighlight ?? ""}`;
    if (scrolledHighlightRef.current === token) return;
    scrolledHighlightRef.current = token;
    if (typeof highlightedRowRef.current.scrollIntoView === "function") {
      highlightedRowRef.current.scrollIntoView({ block: "center" });
    }
  }, [highlightedIndex, rawHighlight, view, zone.name]);

  /** Ends a save that worked. */
  const ended = (sent: Draft[], text: string, targetView: string) => {
    const keys = sent.map(draftKey);
    setReviewing(false);
    setSelected((previous) => new Set([...previous].filter((key) => !keys.includes(key))));
    notify(text);
    reload();
    if (targetView !== "") viewsResource.reload();
  };
  const runSave = async () => {
    if (!draftsMatch) return;
    const targetView = draftView;
    const sent = drafts.list;
    if (sent.length === 0) return;
    const epoch = drafts.start(sent);
    if (epoch === null) return;
    let result;
    try {
      result = await api.saveBatch(
        zone.name,
        sent.map(toChange),
        targetView === "" ? undefined : targetView,
      );
    } catch (error) {
      if (!drafts.isCurrent(epoch)) return;
      const there = alreadyThere(sent, drafts.unsure, error).length;
      drafts.fail(sent, error, epoch);
      if (there === sent.length) {
        ended(
          sent,
          there === 1 ? "The change was already saved." : "They were already saved.",
          targetView,
        );
        return;
      }
      setReviewing(true);
      // The list behind the review shows what there is. The changes keep the version they had.
      if (mayBeDone(error) || there > 0 || isStale(error)) {
        pages.reload();
        // The zone itself may be gone, or out of the reach of the account.
        reload();
        if (targetView !== "") viewsResource.reload();
      }
      return;
    }
    if (!drafts.isCurrent(epoch)) return;
    drafts.settle(sent, (draft) => setAfter(draft, result), epoch);
    ended(
      sent,
      sent.length === 1 ? "1 change saved." : `${String(sent.length)} changes saved.`,
      targetView,
    );
  };
  /** A save that has changes in conflict is always refused: each of them needs a decision first. */
  const startSave = () => {
    if (!draftsMatch) return;
    if (drafts.list.some((draft) => openConflict(drafts.failure, draft) !== undefined)) {
      setReviewing(true);
    } else if (!drafts.saving) {
      void runSave();
    }
  };

  const setFilter = (key: string, value: string) => {
    setParams(
      (previous) => {
        const next = new URLSearchParams(previous);
        if (value === "") next.delete(key);
        else next.set(key, value);
        next.delete("page");
        return next;
      },
      { replace: true },
    );
  };

  const clearHighlight = () => {
    setParams(
      (previous) => {
        const next = new URLSearchParams(previous);
        next.delete("highlight");
        return next;
      },
      { replace: true },
    );
  };

  const changeView = (next: string) => {
    if (next === view || drafts.saving) return;
    setFilter("view", next);
  };

  const { get, put, remove } = drafts;
  const viewDrafts = useMemo(() => (draftsMatch ? drafts.list : []), [draftsMatch, drafts.list]);
  const viewGet = useCallback(
    (key: string) => (draftsMatch ? get(key) : undefined),
    [draftsMatch, get],
  );
  const overrideEligible =
    canEdit &&
    !missingView &&
    !noAccessibleViews &&
    (!namedView || !viewsResource.loading) &&
    overrideNameParam !== "" &&
    overrideTypeParam !== "" &&
    overrideTypeParam !== "SOA" &&
    (!namedView || !viewForbiddenTypes.has(overrideTypeParam));
  const overrideBlockedByDrafts = overrideEligible && !draftsMatch && hasUnsaved;
  const overrideReady = overrideEligible && draftsMatch;
  const overrideToken = overrideReady
    ? `${view}\0${overrideNameParam}\0${overrideTypeParam}\0${overrideTtlParam ?? ""}\0${overrideValueParam ?? ""}`
    : "";
  if (overrideToken !== "" && consumedOverride !== overrideToken) {
    setConsumedOverride(overrideToken);
    const parsedTtl =
      overrideTtlParam !== null && /^\d{1,10}$/.test(overrideTtlParam.trim())
        ? Number(overrideTtlParam.trim())
        : 3600;
    const existingDraft = viewGet(draftKey({ name: overrideNameParam, type: overrideTypeParam }));
    setEditing(
      existingDraft !== undefined
        ? { draft: existingDraft }
        : {
            draft: undefined,
            overrideSeed: {
              name: untrusted(overrideNameParam),
              type: overrideTypeParam,
              ttl: parsedTtl,
              records:
                overrideValueParam !== null && overrideValueParam.trim() !== ""
                  ? [untrusted(overrideValueParam.trim())]
                  : [],
              fromGenerate: true,
            },
          },
    );
  }
  useEffect(() => {
    if (
      consumedOverride !== "" &&
      (params.has("override_name") ||
        params.has("override_type") ||
        params.has("override_ttl") ||
        params.has("override_value"))
    ) {
      setParams(
        (previous) => {
          const next = new URLSearchParams(previous);
          next.delete("override_name");
          next.delete("override_type");
          next.delete("override_ttl");
          next.delete("override_value");
          return next;
        },
        { replace: true },
      );
    }
  }, [consumedOverride, params, setParams]);
  const viewPut = useCallback(
    (...next: Draft[]) => {
      if (draftsMatch) put(...next);
    },
    [draftsMatch, put],
  );
  // The rows are drawn again only when something of them changes: there may be thousands.
  const select = useCallback((key: string, on: boolean) => {
    setSelected((previous) => {
      const next = new Set(previous);
      if (on) next.add(key);
      else next.delete(key);
      return next;
    });
  }, []);
  const editSet = useCallback(
    (set: RRset, existingDraft: Draft | undefined) => {
      editFetchRef.current?.abort();
      editFetchRef.current = null;
      setEditLoadError(undefined);
      const merged =
        set.merged_from !== undefined && set.merged_from.length > 0 ? set.merged_from : undefined;
      if (existingDraft !== undefined || merged === undefined) {
        setLoadingEditKey(undefined);
        setEditing({ draft: existingDraft ?? unchanged(set), mergedFrom: merged });
        return;
      }
      const key = draftKey(set);
      const controller = new AbortController();
      editFetchRef.current = controller;
      setLoadingEditKey(key);
      api
        .getRRset(zone.name, set.name, set.type, namedView ? view : undefined, controller.signal)
        .then(
          (directSet) => {
            if (controller.signal.aborted) return;
            setLoadingEditKey(undefined);
            setEditing({ draft: unchanged(directSet), mergedFrom: merged });
          },
          (error: unknown) => {
            if (controller.signal.aborted) return;
            setLoadingEditKey(undefined);
            setEditLoadError(error);
          },
        );
    },
    [namedView, view, zone.name],
  );
  const overrideLocally = useCallback(
    (set: RRset) => {
      setEditing({
        draft: undefined,
        overrideSeed: {
          name: set.name,
          type: set.type,
          ttl: set.ttl,
          records: set.records,
          sourceGroup: set.source_group,
          fromDefaultView: isFromDefaultView(set),
          merge: set.merge,
        },
      });
    },
    [isFromDefaultView],
  );

  const added = viewDrafts.filter((d) => d.base === null);
  const chosen = (items ?? []).filter(
    (s) => isOwnDirect(s) && (s.merged_from?.length ?? 0) === 0 && selected.has(draftKey(s)),
  );
  const filtered = name !== "" || type !== "" || inactive || originParam !== "";
  const pending = viewDrafts.length;
  const pendingUndone = draftsMatch ? drafts.undone : 0;
  const availableTypes = useMemo(() => {
    const base = namedView
      ? allRecordTypes.filter((t) => !viewForbiddenTypes.has(t.type))
      : allRecordTypes;
    const known = new Set(base.map((t) => t.type));
    const extras = new Set<string>();
    for (const set of items ?? []) {
      if (!known.has(set.type) && (!namedView || !viewForbiddenTypes.has(set.type))) {
        extras.add(set.type);
      }
    }
    for (const draft of viewDrafts) {
      if (!known.has(draft.type) && (!namedView || !viewForbiddenTypes.has(draft.type))) {
        extras.add(draft.type);
      }
    }
    if (type !== "" && type !== CUSTOM_FILTER_TYPE && !known.has(type)) extras.add(type);
    return [...base.map((t) => t.type), ...[...extras].sort()];
  }, [items, namedView, type, viewDrafts]);
  const applyCustomTypeFilter = () => {
    const err = filterTypeError(customFilterValue, namedView);
    if (err !== undefined) {
      setCustomFilterError(err);
      return;
    }
    const next = canonicalType(customFilterValue);
    setCustomFilterError(undefined);
    setCustomFilterOpen(false);
    setFilter("type", next);
  };
  const inactiveCount = namedView ? (activeViewInfo?.inactive ?? 0) : zone.inactive_rrset_count;
  const generateRuleCount = namedView
    ? (activeViewInfo?.generate_rule_count ?? 0)
    : (zone.generate_rule_count ?? 0);

  return (
    <>
      <div className="toolbar">
        <div className="toolbar-filters" role="search" aria-label="Filter records">
          {(namedViews.length > 0 || namedView) && (
            <SelectField
              label="View"
              value={view}
              disabled={drafts.saving}
              options={[
                ...(hasDefaultView ? [{ value: "", label: "Default" }] : []),
                ...namedViews.map((v) => ({
                  value: v.name,
                  label: `${v.name} (priority ${String(v.priority)})`,
                })),
              ]}
              onChange={changeView}
            />
          )}
          <SearchField code param="name" label="Name" placeholder="Part of the name" />
          <SelectField
            label="Type"
            value={customFilterOpen ? CUSTOM_FILTER_TYPE : type}
            options={[
              { value: "", label: "All" },
              ...availableTypes.map((t) => ({ value: t, label: t })),
              { value: CUSTOM_FILTER_TYPE, label: "Other (TYPEnnn)…" },
            ]}
            onChange={(value) => {
              if (value === CUSTOM_FILTER_TYPE) {
                setCustomFilterOpen(true);
                setCustomFilterValue("");
                setCustomFilterError(undefined);
              } else {
                setCustomFilterOpen(false);
                setCustomFilterError(undefined);
                setFilter("type", value);
              }
            }}
          />
          {customFilterOpen && (
            <div className="row">
              <TextField
                code
                label="Custom type"
                placeholder="TYPE65280"
                value={customFilterValue}
                error={customFilterError}
                onChange={(value) => {
                  setCustomFilterValue(value);
                  if (customFilterError !== undefined) setCustomFilterError(undefined);
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    applyCustomTypeFilter();
                  }
                }}
              />
              <Button small onPress={applyCustomTypeFilter}>
                Apply type filter
              </Button>
            </div>
          )}
          {!missingView &&
            !noAccessibleViews &&
            !inactive &&
            !inheritedFallback &&
            canShowInherited && (
              <Checkbox
                label="Show inherited"
                checked={showInherited}
                onChange={(checked) => {
                  setParams(
                    (previous) => {
                      const next = new URLSearchParams(previous);
                      next.set("inherited", checked ? "true" : "false");
                      if (!checked) next.delete("origin");
                      next.delete("page");
                      return next;
                    },
                    { replace: true },
                  );
                }}
              />
            )}
          {!missingView && !noAccessibleViews && showInherited && (
            <SelectField
              label="Origin"
              value={originParam}
              options={[
                { value: "", label: "All" },
                { value: "direct", label: "Direct" },
                { value: "inherited", label: "Inherited" },
              ]}
              onChange={(value) => {
                setFilter("origin", value);
              }}
            />
          )}
          {!missingView && !noAccessibleViews && (inactiveCount > 0 || inactive) && (
            <Checkbox
              label={`Only inactive (${String(inactiveCount)})`}
              checked={inactive}
              onChange={(checked) => {
                setFilter("inactive", checked ? "true" : "");
              }}
            />
          )}
        </div>
        {canEdit && !missingView && !noAccessibleViews && (
          <Button
            look="primary"
            onPress={() => {
              setEditing({ draft: undefined });
            }}
          >
            Add record set
          </Button>
        )}
      </div>

      {inheritedFallback && (
        <Notice tone="info" title="Inherited records hidden">
          <p>
            Your current credential cannot read inherited record group entries. Showing direct
            records only.
          </p>
        </Notice>
      )}

      {recordCertsResource.error !== undefined && (
        <Notice tone="warning" title="Could not load record certificate status">
          <p>
            <Data sentence value={errorMessage(recordCertsResource.error)} />
          </p>
          <p>
            <Button small onPress={recordCertsResource.reload}>
              Retry
            </Button>
          </p>
        </Notice>
      )}

      {editLoadError !== undefined && (
        <Notice tone="danger" alert title="Could not load direct records for editing">
          <p>
            <Data sentence value={errorMessage(editLoadError)} />
          </p>
          <p>
            <Button
              small
              onPress={() => {
                setEditLoadError(undefined);
              }}
            >
              Dismiss
            </Button>
          </p>
        </Notice>
      )}

      {overrideBlockedByDrafts && (
        <Notice tone="warning" alert title="Pending changes in another view">
          <p>
            You have pending changes in{" "}
            {draftView === "" ? (
              "the Default view"
            ) : (
              <>
                view{" "}
                <code>
                  <Data value={draftView} />
                </code>
              </>
            )}
            . Save or discard them before creating the explicit override for{" "}
            <code>
              <Data value={overrideNameParam} /> {overrideTypeParam}
            </code>
            .
          </p>
          <div className="row">
            <Button
              small
              look="primary"
              isDisabled={drafts.saving}
              onPress={() => {
                setParams(
                  (previous) => {
                    const next = new URLSearchParams(previous);
                    if (draftView === "") next.delete("view");
                    else next.set("view", draftView);
                    next.delete("override_name");
                    next.delete("override_type");
                    next.delete("override_ttl");
                    next.delete("override_value");
                    return next;
                  },
                  { replace: true },
                );
              }}
            >
              Go to pending changes
            </Button>
            <Button small isDisabled={drafts.saving} onPress={discardDrafts}>
              Discard pending changes
            </Button>
          </div>
        </Notice>
      )}

      {!missingView && (
        <GroupWarningsNotice
          warnings={namedView ? activeViewInfo?.group_warnings : zone.group_warnings}
        />
      )}

      {zone.kind === "primary" && !missingView && !noAccessibleViews && generateRuleCount > 0 && (
        <Notice tone="info">
          <p>
            {generateRuleCount === 1
              ? "1 dynamic $GENERATE rule is active"
              : `${String(generateRuleCount)} dynamic $GENERATE rules are active`}{" "}
            on this {namedView ? "view" : "zone"} (synthesized on demand, not listed in this table).{" "}
            <Link
              to={
                namedView
                  ? `${zonePath(zone.name, "generate")}?view=${encodeURIComponent(view)}`
                  : zonePath(zone.name, "generate")
              }
            >
              Manage $GENERATE rules
            </Link>
          </p>
        </Notice>
      )}

      {missingView && (
        <Notice tone="warning" title="View not found">
          <p>
            There is no named view{" "}
            <code>
              <Data value={view} />
            </code>{" "}
            in this zone.
          </p>
          <div className="row">
            {hasDefaultView ? (
              <Button
                small
                look="primary"
                isDisabled={drafts.saving}
                onPress={() => {
                  changeView("");
                }}
              >
                Switch to Default view
              </Button>
            ) : (
              firstAllowedView !== "" && (
                <Button
                  small
                  look="primary"
                  isDisabled={drafts.saving}
                  onPress={() => {
                    changeView(firstAllowedView);
                  }}
                >
                  Switch to <Data value={firstAllowedView} />
                </Button>
              )
            )}
            <Link className="button button-plain button-small" to={zonePath(zone.name, "views")}>
              Manage views
            </Link>
          </div>
        </Notice>
      )}

      {namedView && !missingView && (
        <Notice
          tone="info"
          title={
            <>
              View <Data value={view} />
            </>
          }
        >
          {hasDefaultView ? (
            <p>
              This view stores only overridden record sets. All other record sets, including{" "}
              <code>SOA</code> and managed DNSSEC records, are inherited from the Default view.
              Deleting a record set here removes the override so it falls back to Default.
            </p>
          ) : (
            <p>
              Showing records in view{" "}
              <code>
                <Data value={view} />
              </code>
              .
            </p>
          )}
        </Notice>
      )}

      {!missingView && added.length > 0 && (
        <section aria-labelledby="new-sets">
          <h2 id="new-sets">New, not saved yet</h2>
          <Table label="New record sets" columns={["Name", "Type", "TTL", "Records", "Actions"]}>
            {added.map((draft) => (
              <Row key={draftKey(draft)} mark="new">
                <HeaderCell className="code">
                  <Data value={draft.name} />
                </HeaderCell>
                <Cell label="Type" className="code cell-short">
                  {draft.type}
                </Cell>
                <Cell label="TTL" className="code cell-short">
                  {draft.value?.ttl}
                </Cell>
                <Cell label="Records">
                  {draft.value === null ? (
                    <ChangeBadge draft={draft} />
                  ) : (
                    <RecordList records={draft.value.records} />
                  )}
                </Cell>
                <Cell className="cell-actions">
                  {canEdit && draft.value !== null && (
                    <Button
                      small
                      aria-label={`Edit ${plain(draft.name)} ${draft.type}`}
                      onPress={() => {
                        setEditing({ draft });
                      }}
                    >
                      Edit
                    </Button>
                  )}
                  <Button
                    small
                    aria-label={`Undo the new ${plain(draft.name)} ${draft.type}`}
                    onPress={() => {
                      drafts.remove(draftKey(draft));
                    }}
                  >
                    Undo
                  </Button>
                </Cell>
              </Row>
            ))}
          </Table>
        </section>
      )}

      {!missingView && canEdit && chosen.length > 0 && (
        <div className="selection" role="group" aria-label="Selected record sets">
          <span role="status">{chosen.length} selected</span>
          <Button
            small
            onPress={() => {
              setBulkTtl(true);
            }}
          >
            Change TTL
          </Button>
          <Button
            small
            look="danger"
            onPress={() => {
              viewPut(
                ...chosen
                  .filter((set) => canDelete(set, namedView))
                  .map((set) => deletion(set, viewGet(draftKey(set)))),
              );
              setSelected(new Set());
            }}
          >
            Delete
          </Button>
          <Button
            small
            look="quiet"
            onPress={() => {
              setSelected(new Set());
            }}
          >
            Clear selection
          </Button>
        </div>
      )}

      {!missingView && highlight !== undefined && highlightedSet !== undefined && (
        <Notice
          tone="info"
          title={
            <>
              Highlighted record:{" "}
              <code>
                <Data value={highlightedSet.name} /> {highlightedSet.type}
              </code>
            </>
          }
        >
          {canEdit && !draftsMatch && hasUnsaved && (
            <p>
              Pending changes in another view are preserved. Save or discard them before editing in
              this view.
            </p>
          )}
          <div className="row">
            {canEdit &&
              draftsMatch &&
              isOwnDirect(highlightedSet) &&
              highlightedSet.editable &&
              (!namedView || !viewForbiddenTypes.has(highlightedSet.type)) && (
                <Button
                  small
                  look="primary"
                  onPress={() => {
                    editSet(highlightedSet, viewGet(highlightKey));
                  }}
                >
                  Open editor
                </Button>
              )}
            {canEdit &&
              draftsMatch &&
              !isOwnDirect(highlightedSet) &&
              !directKeys.has(highlightKey) &&
              viewGet(highlightKey) === undefined &&
              highlightedSet.type !== "SOA" &&
              (!namedView || !viewForbiddenTypes.has(highlightedSet.type)) && (
                <Button
                  small
                  look="primary"
                  onPress={() => {
                    overrideLocally(highlightedSet);
                  }}
                >
                  Override locally
                </Button>
              )}
            <Button small look="quiet" onPress={clearHighlight}>
              Clear highlight
            </Button>
          </div>
        </Notice>
      )}

      {!missingView &&
        (() => {
          const shownItems = needViewDirectKeys && viewDirectKeys === undefined ? undefined : items;
          const listLoading =
            pages.loading || (needViewDirectKeys && viewDirectKeysResource.loading);
          const listError =
            pages.error ?? (needViewDirectKeys ? viewDirectKeysResource.error : undefined);
          const reloadAll = () => {
            pages.reload();
            if (needViewDirectKeys) viewDirectKeysResource.reload();
          };
          const colCount = canEdit ? 6 : 5;
          return (
            <>
              {listError !== undefined && !listLoading && (
                <LoadError what="records" error={listError} onRetry={reloadAll} />
              )}
              {shownItems === undefined && listLoading && <Loading what="records" />}
              {shownItems?.length === 0 && page === 1 && (
                <div className="empty">
                  <p>
                    {noAccessibleViews
                      ? "No accessible views are configured for your account in this zone."
                      : filtered
                        ? "No record set matches this filter."
                        : namedView
                          ? hasDefaultView
                            ? "No overridden record sets in this view. All queries matching this view inherit records from the Default view."
                            : "No record sets in this view."
                          : "No record sets."}
                  </p>
                </div>
              )}
              {shownItems !== undefined && (shownItems.length > 0 || page > 1) && (
                <>
                  {shownItems.length === 0 ? (
                    <div className="empty">
                      <p>This page has no record sets.</p>
                    </div>
                  ) : (
                    <Table
                      label="Record sets"
                      columns={[
                        ...(canEdit ? [{ label: "Select", hidden: true } as const] : []),
                        "Name",
                        "Type",
                        "TTL",
                        "Records",
                        ...(canEdit ? ["Actions"] : []),
                      ]}
                    >
                      <VirtualRows
                        items={shownItems}
                        enabled={perPage === "all"}
                        colSpan={colCount}
                        pinnedIndex={highlightedIndex >= 0 ? highlightedIndex : undefined}
                        renderRow={(set, idx) => {
                          const key = draftKey(set);
                          const direct = isOwnDirect(set);
                          const fromDefaultView = isFromDefaultView(set);
                          const isHighlighted = idx === highlightedIndex;
                          const ownerFqdn =
                            recordCertByFqdn.size > 0 &&
                            direct &&
                            !namedView &&
                            CERT_ELIGIBLE_RECORD_TYPES.has(set.type)
                              ? absolute(keyOf(set.name), keyOf(zone.name))
                                  .toLowerCase()
                                  .replace(/\.$/, "")
                              : "";
                          const recordCert =
                            ownerFqdn !== "" ? recordCertByFqdn.get(ownerFqdn) : undefined;
                          return (
                            <SetRow
                              key={rowKeyOf(set, direct)}
                              set={set}
                              zone={zone.name}
                              namedView={namedView}
                              direct={direct}
                              fromDefaultView={fromDefaultView}
                              draft={direct ? viewGet(key) : undefined}
                              hasDirect={direct || directKeys.has(key)}
                              pendingOverride={!direct && viewGet(key) !== undefined}
                              loadingEdit={direct && loadingEditKey === key}
                              recordCert={recordCert}
                              selected={
                                direct && (set.merged_from?.length ?? 0) === 0 && selected.has(key)
                              }
                              highlighted={isHighlighted}
                              rowRef={isHighlighted ? highlightedRowRef : undefined}
                              canEdit={canEdit}
                              onSelect={select}
                              onEdit={editSet}
                              onOverride={overrideLocally}
                              onPut={viewPut}
                              onUndo={remove}
                            />
                          );
                        }}
                      />
                    </Table>
                  )}
                  <PaginationBar
                    what="record sets"
                    singular="record set"
                    shownCount={shownItems.length}
                    totalCount={
                      originParam !== "" && pages.totalPages <= 1
                        ? shownItems.length
                        : pages.totalCount
                    }
                    page={page}
                    perPage={perPage}
                    totalPages={pages.totalPages}
                    truncated={pages.truncated}
                    loading={listLoading}
                    onPageChange={setPage}
                    onPerPageChange={setPerPage}
                    onSwitchToPaginated={() => {
                      setPerPage(100);
                    }}
                  />
                </>
              )}
            </>
          );
        })()}

      {(pending > 0 || pendingUndone > 0) && (
        <section className="pending" aria-label="Pending changes">
          <ServerState />
          <div className="pending-bar" ref={followPending}>
            <p role="status">
              <strong>
                {pending === 0
                  ? "Undone while it was being saved"
                  : pending === 1
                    ? "1 pending change"
                    : `${String(pending)} pending changes`}
              </strong>
              {!canEdit && " You can only read this zone now: they cannot be saved."}
            </p>
            <div className="row">
              {pending > 0 && (
                <>
                  <Button look="quiet" onPress={discardDrafts}>
                    Discard all
                  </Button>
                  <Button
                    onPress={() => {
                      setReviewing(true);
                    }}
                  >
                    Review
                  </Button>
                </>
              )}
              {(canEdit || drafts.saving) && (
                <Button look="primary" isPending={drafts.saving} onPress={startSave}>
                  {drafts.saving ? "Saving…" : "Save changes"}
                </Button>
              )}
            </div>
          </div>
        </section>
      )}

      {editing && (
        <RecordDialog
          zoneName={zone.name}
          view={namedView ? view : undefined}
          overrideSeed={editing.overrideSeed}
          mergedFrom={editing.mergedFrom}
          draft={editing.draft}
          canEdit={canEdit}
          zoneDns01Enabled={Boolean(zone.dns01_enabled)}
          conflict={
            draftsMatch && editing.draft ? openConflict(drafts.failure, editing.draft) : undefined
          }
          isTaken={(key) => viewGet(key) !== undefined || directKeys.has(key)}
          onApply={(draft) => {
            if (!draftsMatch) {
              notify(
                "Save or discard your pending changes in the other view before applying changes here.",
              );
              return;
            }
            viewPut(draft);
            setEditing(undefined);
          }}
          onClose={() => {
            setEditing(undefined);
          }}
        />
      )}
      {reviewing && !editing && draftsMatch && (
        <ReviewDialog
          zoneName={zone.name}
          view={draftView === "" ? undefined : draftView}
          drafts={drafts}
          saving={drafts.saving}
          canEdit={canEdit}
          onEdit={(draft) => {
            const matching = (allItems ?? []).find(
              (s) => isOwnDirect(s) && draftKey(s) === draftKey(draft),
            );
            setEditing({
              draft,
              mergedFrom:
                matching?.merged_from !== undefined && matching.merged_from.length > 0
                  ? matching.merged_from
                  : undefined,
            });
          }}
          onSave={startSave}
          onConflict={(sent, error) => {
            drafts.fail(sent, error);
            pages.reload();
            reload();
          }}
          onClose={() => {
            setReviewing(false);
          }}
        />
      )}
      {bulkTtl && (
        <BulkTtlDialog
          count={chosen.length}
          canEdit={canEdit}
          onClose={() => {
            setBulkTtl(false);
          }}
          onApply={(ttl) => {
            viewPut(
              ...chosen
                .filter((set) => set.editable && (!namedView || !viewForbiddenTypes.has(set.type)))
                .map((set) => viewGet(draftKey(set)) ?? unchanged(set))
                .flatMap(({ name, type, base, value, meta }) =>
                  value
                    ? [
                        {
                          name,
                          type,
                          base,
                          value: { ...value, ttl },
                          ...(meta !== undefined ? { meta } : {}),
                        },
                      ]
                    : [],
                ),
            );
            setSelected(new Set());
            setBulkTtl(false);
          }}
        />
      )}
    </>
  );
}

interface SetRowProps {
  set: RRset;
  zone: Untrusted;
  namedView: boolean;
  /** Whether this row is stored directly in the currently viewed target (zone or named view). */
  direct: boolean;
  /** Whether this row is inherited from the Default view while inspecting a named view. */
  fromDefaultView: boolean;
  /** The change to it that was not saved yet (direct sets only). */
  draft: Draft | undefined;
  /** Whether a direct record already exists at this (name, type). */
  hasDirect: boolean;
  /** Whether a pending local override draft exists for this inherited (name, type). */
  pendingOverride: boolean;
  /** Whether direct records are being loaded from the API before opening RecordDialog. */
  loadingEdit: boolean;
  /** Dedicated per-record TLS certificate for this owner, if any (F23). */
  recordCert?: ZoneCertificate | undefined;
  selected: boolean;
  highlighted: boolean;
  rowRef?: Ref<HTMLTableRowElement> | undefined;
  canEdit: boolean;
  onSelect: (key: string, on: boolean) => void;
  onEdit: (set: RRset, draft: Draft | undefined) => void;
  onOverride: (set: RRset) => void;
  onPut: (draft: Draft) => void;
  onUndo: (key: string) => void;
}

const SetRow = memo(function SetRow(props: SetRowProps) {
  const {
    set,
    zone,
    namedView,
    direct,
    fromDefaultView,
    draft,
    hasDirect,
    pendingOverride,
    loadingEdit,
    recordCert,
    selected,
    highlighted,
    rowRef,
    canEdit,
    onSelect,
    onEdit,
    onOverride,
    onPut,
    onUndo,
  } = props;
  const key = draftKey(set);
  const label = `${plain(set.name)} ${set.type}`;
  const isMergedDirect = direct && (set.merged_from?.length ?? 0) > 0;
  const editable = direct && set.editable && (!namedView || !viewForbiddenTypes.has(set.type));
  const canOverride =
    !direct &&
    !hasDirect &&
    !pendingOverride &&
    set.type !== "SOA" &&
    (!namedView || !viewForbiddenTypes.has(set.type));
  const rowMark = draft
    ? draft.value
      ? "changed"
      : "deleted"
    : !set.active
      ? "inactive"
      : set.overridden === true
        ? "overridden"
        : "";

  return (
    <Row mark={rowMark} highlighted={highlighted} rowRef={rowRef}>
      {canEdit && (
        <Cell className="cell-check">
          {direct && (
            <input
              type="checkbox"
              aria-label={`Select ${label}`}
              disabled={isMergedDirect}
              title={
                isMergedDirect
                  ? "Merged record sets must be edited individually to avoid materializing group records."
                  : undefined
              }
              checked={selected}
              onChange={(e) => {
                onSelect(key, e.target.checked);
              }}
            />
          )}
        </Cell>
      )}
      <HeaderCell className="code">
        <span title={plain(displayName(set.name, zone))}>
          <Data value={set.name} />
        </span>
        {highlighted && (
          <>
            {" "}
            <Badge tone="info">Highlighted</Badge>
          </>
        )}
      </HeaderCell>
      <Cell label="Type" className="code cell-short">
        {set.type}
      </Cell>
      <Cell label="TTL" className="code cell-short">
        <span title={describeTtl(draft?.value?.ttl ?? set.ttl)}>
          {draft?.value?.ttl ?? set.ttl}
        </span>
      </Cell>
      <Cell label="Records">
        {draft?.value ? (
          <Diff before={draft.base} after={draft.value} />
        ) : (
          <RecordList records={set.records} />
        )}
        {(!direct ||
          (set.merged_from !== undefined && set.merged_from.length > 0) ||
          set.overridden === true ||
          (draft?.meta?.override_groups ?? set.override_groups) === true) && (
          <p className="row-note">
            {set.origin === "group" && set.source_group !== undefined && (
              <>
                <Badge tone="info">
                  Group: <Data value={set.source_group} />
                </Badge>{" "}
              </>
            )}
            {set.origin === "template" && (
              <>
                <Badge tone="neutral">Template</Badge>{" "}
              </>
            )}
            {fromDefaultView && (
              <>
                <Badge tone="neutral">Default view</Badge>{" "}
              </>
            )}
            {set.merged_from !== undefined && set.merged_from.length > 0 && (
              <>
                <Badge tone="info">Merged</Badge>{" "}
                <span className="muted">
                  from <DataList values={set.merged_from} />
                </span>{" "}
              </>
            )}
            {set.overridden === true && (
              <>
                <Badge tone="neutral">Overridden</Badge>{" "}
                <span className="muted">Shadowed by a higher-precedence record.</span>{" "}
              </>
            )}
            {set.origin === "group" && set.merge === true && (
              <>
                <Badge tone="neutral">Merge</Badge>{" "}
              </>
            )}
            {direct && (draft?.meta?.override_groups ?? set.override_groups) === true && (
              <Badge tone="info">Overrides groups</Badge>
            )}
          </p>
        )}
        {!set.active && (
          <p className="row-note">
            <Badge tone="warning">Inactive</Badge> {whyInactive(set)}
          </p>
        )}
        {(draft?.meta?.disabled ?? set.disabled) === true && (
          <p className="row-note">
            <Badge tone="warning">Disabled</Badge> Excluded from DNS answers, DNSSEC and AXFR.
          </p>
        )}
        {(() => {
          const shownComment = draft?.meta?.comment ?? set.comment;
          return shownComment !== undefined && raw(shownComment) !== raw("") ? (
            <p className="row-note">
              Comment: <Data value={shownComment} />
            </p>
          ) : null;
        })()}
        {(() => {
          const shownWeights =
            draft?.meta?.weights !== undefined ? draft.meta.weights : set.weights;
          return shownWeights !== undefined && shownWeights !== null && shownWeights.length > 0 ? (
            <p className="row-note">Weights: {shownWeights.join(", ")}</p>
          ) : null;
        })()}
        {(() => {
          const shownExpires =
            draft?.meta?.expires_at !== undefined ? draft.meta.expires_at : set.expires_at;
          return shownExpires !== undefined && shownExpires !== null ? (
            <p className="row-note">
              Expires at: <Time value={shownExpires} />
            </p>
          ) : null;
        })()}
        {recordCert !== undefined && (
          <p className="row-note">
            <Link
              to={`${zonePath(zone, "certificate")}?cert=${encodeURIComponent(recordCert.cert_id)}`}
              aria-label={`TLS: ${certStatusLabel(recordCert.status)} certificate for ${plain(recordCert.record_name ?? recordCert.cert_id)}`}
            >
              <CertStatusBadge status={recordCert.status} prefix="TLS" />
            </Link>
          </p>
        )}
        {recordCert === undefined &&
          (draft?.meta?.auto_certificate ?? set.auto_certificate) === true && (
            <p className="row-note">
              <Badge tone="info">Dedicated TLS certificate</Badge>
            </p>
          )}
        {set.supersedes.length > 0 && !draft && (
          <p className="row-note">Keeps {set.supersedes.join(", ")} at this name inactive.</p>
        )}
        {draft && (
          <p className="row-note">
            <ChangeBadge draft={draft} />
            {reactivated(draft).length > 0 &&
              ` Active again after it: ${reactivated(draft).join(", ")}.`}
          </p>
        )}
      </Cell>
      {canEdit && (
        <Cell className="cell-actions">
          {direct ? (
            <>
              {editable && draft?.value !== null && (
                <Button
                  small
                  aria-label={`Edit ${label}`}
                  isPending={loadingEdit}
                  onPress={() => {
                    onEdit(set, draft);
                  }}
                >
                  Edit
                </Button>
              )}
              {draft ? (
                <Button
                  small
                  aria-label={`Undo the change to ${label}`}
                  onPress={() => {
                    onUndo(key);
                  }}
                >
                  Undo
                </Button>
              ) : (
                canDelete(set, namedView) && (
                  <Button
                    small
                    aria-label={`Delete ${label}`}
                    onPress={() => {
                      onPut(deletion(set, undefined));
                    }}
                  >
                    Delete
                  </Button>
                )
              )}
            </>
          ) : canOverride ? (
            <Button
              small
              aria-label={`Override locally ${label}`}
              onPress={() => {
                onOverride(set);
              }}
            >
              Override locally
            </Button>
          ) : pendingOverride ? (
            <span className="muted">Pending local override</span>
          ) : null}
        </Cell>
      )}
    </Row>
  );
});

function whyInactive({ inactive_reason, superseded_by }: RRset): string {
  return inactive_reason === "not_accepted"
    ? "Not answered: it came from a server of another version, and this one does not know how to use it."
    : `Not answered: ${superseded_by.join(", ")} at this name was saved later, and a CNAME cannot live with other types.`;
}

const shown = 6;

/** Records of a set, one per line. Long sets start folded. */
function RecordList({ records }: { records: Untrusted[] }) {
  const [all, setAll] = useState(false);
  const visible = all ? records : records.slice(0, shown);
  return (
    <>
      <ul className="code-list">
        {visible.map((record) => (
          <li key={keyOf(record)}>
            <Data value={record} />
          </li>
        ))}
      </ul>
      {records.length > shown && !all && (
        <Button
          small
          look="quiet"
          onPress={() => {
            setAll(true);
          }}
        >
          Show all {records.length}
        </Button>
      )}
    </>
  );
}

function BulkTtlDialog({
  count,
  canEdit,
  onApply,
  onClose,
}: {
  count: number;
  canEdit: boolean;
  onApply: (ttl: number) => void;
  onClose: () => void;
}) {
  const [ttl, setTtl] = useState("3600");
  const [problem, setProblem] = useState<string>();
  const { guard } = useUnsaved(ttl === "3600" ? undefined : "The new TTL");
  const close = () => {
    guard(onClose);
  };
  return (
    <Dialog title="Change TTL" onClose={close}>
      <form
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          const found = ttlError(ttl);
          setProblem(found);
          if (canEdit && found === undefined) onApply(Number(ttl));
        }}
      >
        {!canEdit && <OnlyReads what="this" />}
        <TextField
          code
          autoFocus
          label={`New TTL of ${count === 1 ? "1 record set" : `${String(count)} record sets`}`}
          inputMode="numeric"
          value={ttl}
          onChange={setTtl}
          error={problem}
          hint={ttlError(ttl) === undefined ? `Seconds: ${describeTtl(Number(ttl))}` : "Seconds"}
        />
        <div className="dialog-actions">
          <Button onPress={close}>Cancel</Button>
          {canEdit && (
            <Button type="submit" look="primary">
              Add to pending changes
            </Button>
          )}
        </div>
      </form>
    </Dialog>
  );
}
