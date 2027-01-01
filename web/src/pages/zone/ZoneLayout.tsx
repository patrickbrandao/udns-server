import { useCallback, useEffect, useEffectEvent, useRef, useState } from "react";
import { Link, Outlet, useLocation, useParams } from "react-router";
import { isReverseZoneName } from "../../api/algorithms";
import { api, ApiError } from "../../api/client";
import { isProblem } from "../../api/problem";
import { useResource } from "../../hooks/useResource";
import {
  canManageZoneLifecycle,
  canSeeTenants,
  roleMayOpen,
  usePageHandle,
  zoneCapabilities,
  zoneMayOpen,
} from "../../layout/access";
import { Page } from "../../layout/Page";
import { useAccount, useSession } from "../../session/context";
import { ResourceView } from "../../ui/Async";
import { Data } from "../../ui/Data";
import { DnssecBadge } from "../../ui/DnssecBadge";
import { Notice } from "../../ui/Notice";
import { Time } from "../../ui/Timestamp";
import { useLost, useUnsaved } from "../../ui/unsaved";
import { plain } from "../../untrusted";
import { LostNotice } from "../LostNotice";
import { NotFoundPage } from "../NotFoundPage";
import { tenantPath } from "../tenants/path";
import type { ZoneOutlet } from "./context";
import { useDrafts } from "./drafts";
import { zonePath } from "./path";
import { DraftList } from "./ReviewDialog";

const sections = [
  { path: "", label: "Records", access: "zone-viewer" },
  { path: "generate", label: "Generate ($GENERATE)", access: "zone-viewer" },
  { path: "views", label: "Views", access: "zone-viewer" },
  { path: "dnssec", label: "DNSSEC", access: "zone-viewer" },
  { path: "certificate", label: "Certificate", access: "zone-viewer" },
  { path: "transfers", label: "Transfers", access: "zone-viewer" },
  { path: "history", label: "History", access: "zone-viewer" },
  { path: "tsig-keys", label: "TSIG keys", access: "zone-editor" },
  { path: "settings", label: "Settings", access: "zone-administrator" },
] as const;

/** Heading, sections and notices shared by every page of a zone. */
export function ZoneLayout() {
  const { zone = "" } = useParams();
  // Another zone starts from scratch: pending changes never move between zones.
  return <ZoneFrame key={zone} name={zone} />;
}

function viewOf(search: string): string {
  return (new URLSearchParams(search).get("view") ?? "").trim();
}

function ZoneFrame({ name }: { name: string }) {
  const account = useAccount();
  const { access, path } = usePageHandle();
  const { refusals } = useSession();
  const location = useLocation();
  // A 403 of reading the zone itself caused this increment of `refusals`: do not reload the zone
  // without end. Any other failure (such as 503) must not block later reloads.
  const ownRefusal = useRef(false);
  const resource = useResource(`zone/${name}`, (signal) =>
    api.zone(name, signal).catch((error: unknown) => {
      if (error instanceof ApiError && isProblem(error.problem, "forbidden")) {
        ownRefusal.current = true;
      }
      throw error;
    }),
  );
  const drafts = useDrafts();
  const { reset } = drafts;
  const [draftView, setDraftView] = useState(() => viewOf(location.search));
  const pending = drafts.list.length;
  // What was undone too late also waits for another save.
  const unsaved = pending + drafts.undone;
  const hasUnsaved = unsaved > 0 || drafts.saving;
  const base = zonePath(name);
  const section = sections.find((s) => s.path === path) ?? sections[0];
  const syncView = useCallback(
    (next: string) => {
      if (draftView === next) return;
      reset();
      setDraftView(next);
    },
    [draftView, reset],
  );

  const losesOn = useCallback(
    ({ pathname, search }: { pathname: string; search: string }) =>
      pathname === base && viewOf(search) !== draftView,
    [base, draftView],
  );
  const onDiscard = useCallback(
    ({ pathname, search }: { pathname: string; search: string }) => {
      reset();
      setDraftView(pathname === base ? viewOf(search) : "");
    },
    [base, reset],
  );

  const viewSuffix = draftView === "" ? "" : ` (view ${plain(draftView)})`;
  const { guard } = useUnsaved(
    !hasUnsaved
      ? undefined
      : unsaved === 0
        ? `Changes being saved to ${plain(name)}${viewSuffix}`
        : `${unsaved === 1 ? "1 change" : `${String(unsaved)} changes`} to ${plain(name)}${viewSuffix}`,
    base,
    { losesOn, onDiscard },
  );

  const known = useRef(refusals);
  const readRole = useEffectEvent(() => {
    if (ownRefusal.current) {
      ownRefusal.current = false;
      return;
    }
    resource.reload();
  });
  useEffect(() => {
    if (known.current === refusals) return;
    known.current = refusals;
    readRole();
  }, [refusals]);

  const role = resource.data?.role;
  const gone = resource.error instanceof ApiError && resource.error.status === 404;
  const allowed = !gone && (resource.data === undefined || zoneMayOpen(access, resource.data));
  const lost = useLost(allowed);

  if (gone) {
    return (
      <Page title="Zone not found">
        <LostNotice what={lost} />
        {pending > 0 && (
          <Notice
            tone="warning"
            alert
            title={
              pending === 1 ? "1 change was not saved" : `${String(pending)} changes were not saved`
            }
          >
            <p>They are below, for you to copy, until you leave this page.</p>
          </Notice>
        )}
        <p>
          There is no zone{" "}
          <code>
            <Data value={name} />
          </code>
          , or your account cannot see it.
        </p>
        <p>
          <Link to="/zones">Go to the zones</Link>
        </p>
        <DraftList drafts={drafts.list} />
      </Page>
    );
  }

  const isPrimary = resource.data?.kind === "primary";
  const caps = resource.data ? zoneCapabilities(resource.data) : undefined;
  const canAdminister = role === "administrator" || role === "zone_admin";
  const canEdit = isPrimary && (canAdminister || role === "editor");
  const hasDefaultView = resource.data?.default_view_role !== null;
  const firstAllowedView = resource.data?.accessible_views?.[0] ?? "";
  const canManageDnssec = Boolean(caps?.manage_dnssec);
  const canManageViews = Boolean(caps?.manage_views);
  const canManageTransfers = Boolean(caps?.manage_transfers);
  const canManageTsig = Boolean(caps?.manage_tsig);
  const canManageGroupsBinding = Boolean(caps?.manage_groups_binding);
  const canManageGenerate = Boolean(caps?.manage_generate);
  const canManageOptions = Boolean(caps?.manage_options);
  const canManageCertificates = Boolean(caps?.manage_certificates);
  const canDownloadCertificates =
    Boolean(caps?.download_certificates) || Boolean(caps?.manage_certificates);
  const canManageZone =
    resource.data !== undefined && canManageZoneLifecycle(account, resource.data);
  // Who types the address of a section sees the same as for one that does not exist.
  if (!allowed) {
    return (
      <NotFoundPage lost={lost}>
        {pending > 0 && (
          <p>
            Your pending changes to this zone are still{" "}
            <Link to={draftView === "" ? base : `${base}?view=${encodeURIComponent(draftView)}`}>
              in its records
            </Link>
            .
          </p>
        )}
      </NotFoundPage>
    );
  }
  // Until the role is known, a section that not every role sees is not announced.
  const label = role === undefined && access !== "zone-viewer" ? "" : section.label;
  const visible = sections.filter((s) => {
    if (s.path === "generate" && resource.data !== undefined && resource.data.kind !== "primary") {
      return false;
    }
    if (
      s.path === "certificate" &&
      resource.data !== undefined &&
      (resource.data.kind !== "primary" || isReverseZoneName(plain(resource.data.name)))
    ) {
      return false;
    }
    return resource.data ? zoneMayOpen(s.access, resource.data) : roleMayOpen(s.access, "viewer");
  });
  const sectionHref = (s: (typeof sections)[number]): string => {
    if (s.path === "") {
      if (hasUnsaved && draftView !== "") return `${base}?view=${encodeURIComponent(draftView)}`;
      if (!hasDefaultView && firstAllowedView !== "") {
        return `${base}?view=${encodeURIComponent(firstAllowedView)}`;
      }
    }
    if (s.path === "generate") {
      const activeView = viewOf(location.search);
      const targetView = activeView !== "" ? activeView : !hasDefaultView ? firstAllowedView : "";
      if (targetView !== "") {
        return `${zonePath(name, "generate")}?view=${encodeURIComponent(targetView)}`;
      }
    }
    if (s.path === "history" && !hasDefaultView && firstAllowedView !== "") {
      return `${zonePath(name, "history")}?view=${encodeURIComponent(firstAllowedView)}`;
    }
    return zonePath(name, s.path);
  };
  return (
    <Page
      title={label === "" ? plain(name) : `${plain(name)} ${label}`}
      heading={
        <>
          <span className="code">
            <Data value={name} />
          </span>{" "}
          <span className="h1-section">{label}</span>
        </>
      }
    >
      <nav aria-label="Zone sections">
        <ul className="tabs">
          {visible.map((s) => (
            <li key={s.path}>
              <Link
                to={sectionHref(s)}
                className="tab"
                aria-current={s === section ? "page" : undefined}
              >
                {s.label}
                {s.path === "" && pending > 0 && ` (${String(pending)} pending)`}
              </Link>
            </li>
          ))}
        </ul>
      </nav>
      <ResourceView what="the zone" resource={resource}>
        {(zone) => (
          <>
            <dl className="facts">
              <div>
                <dt>DNSSEC</dt>
                <dd>
                  <DnssecBadge state={zone.dnssec} />
                </dd>
              </div>
              <div>
                <dt>Serial</dt>
                <dd className="code">{zone.serial}</dd>
              </div>
              <div>
                <dt>Changed</dt>
                <dd>
                  <Time value={zone.updated_at} />
                </dd>
              </div>
              <div>
                <dt>Your role</dt>
                <dd>{zone.role}</dd>
              </div>
              {zone.tenant_id !== undefined && zone.tenant_id !== null && zone.tenant_id !== "" && (
                <div>
                  <dt>Tenant</dt>
                  <dd className="code">
                    {canSeeTenants(account) ? (
                      <Link to={tenantPath(zone.tenant_id)}>{zone.tenant_id}</Link>
                    ) : (
                      zone.tenant_id
                    )}
                  </dd>
                </div>
              )}
            </dl>
            {zone.query_log.enabled && (
              <Notice tone="warning" title="The queries to this zone are being logged">
                <p>
                  The log keeps the address of who asks
                  {zone.query_log.until === null ? (
                    ", and has no end set."
                  ) : (
                    <>
                      , until <Time value={zone.query_log.until} />.
                    </>
                  )}{" "}
                  {canManageOptions && <Link to={zonePath(name, "settings")}>Change it</Link>}
                </p>
              </Notice>
            )}
            {section.path === "" && hasDefaultView && zone.stale_challenges.length > 0 && (
              <Notice tone="warning" title="ACME challenges left behind">
                <p>
                  {zone.stale_challenges.length === 1
                    ? "One TXT record"
                    : `${String(zone.stale_challenges.length)} TXT records`}{" "}
                  in <code>_acme-challenge</code>{" "}
                  {zone.stale_challenges.length === 1
                    ? canEdit
                      ? "is older than 24 hours. Delete it if the client that created it has finished."
                      : "is older than 24 hours. Ask an editor to delete it if the client that created it has finished."
                    : canEdit
                      ? "are older than 24 hours. Delete them if the clients that created them have finished."
                      : "are older than 24 hours. Ask an editor to delete them if the clients that created them have finished."}{" "}
                  <Link to={`${base}?name=_acme-challenge&type=TXT`}>
                    {zone.stale_challenges.length === 1 ? "Show it" : "Show them"}
                  </Link>
                </p>
              </Notice>
            )}
            <Outlet
              context={
                {
                  zone,
                  reload: resource.reload,
                  replace: resource.replace,
                  drop: resource.drop,
                  drafts,
                  draftView,
                  syncView,
                  discardDrafts: () => {
                    guard(drafts.clear);
                  },
                  canEdit,
                  canAdminister,
                  hasDefaultView,
                  firstAllowedView,
                  canManageDnssec,
                  canManageViews,
                  canManageTransfers,
                  canManageTsig,
                  canManageGroupsBinding,
                  canManageGenerate,
                  canManageOptions,
                  canManageCertificates,
                  canDownloadCertificates,
                  canManageZone,
                } satisfies ZoneOutlet
              }
            />
          </>
        )}
      </ResourceView>
    </Page>
  );
}
