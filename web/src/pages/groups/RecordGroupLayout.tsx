import { Link, Outlet, useParams } from "react-router";
import { api, ApiError } from "../../api/client";
import { useResource } from "../../hooks/useResource";
import { canSeeTenants, usePageHandle } from "../../layout/access";
import { Page } from "../../layout/Page";
import { useAccount } from "../../session/context";
import { ResourceView } from "../../ui/Async";
import { Badge } from "../../ui/Badge";
import { Data } from "../../ui/Data";
import { Notice } from "../../ui/Notice";
import { Time } from "../../ui/Timestamp";
import { useLost, useUnsaved } from "../../ui/unsaved";
import { plain, raw } from "../../untrusted";
import { LostNotice } from "../LostNotice";
import { NotFoundPage } from "../NotFoundPage";
import { tenantPath } from "../tenants/path";
import { useDrafts } from "../zone/drafts";
import { DraftList } from "../zone/ReviewDialog";
import type { RecordGroupOutlet } from "./context";
import { groupPath } from "./path";

const sections = [
  { path: "", label: "Records", adminOnly: false },
  { path: "zones", label: "Linked zones", adminOnly: false },
  { path: "history", label: "History", adminOnly: false },
  { path: "settings", label: "Settings", adminOnly: true },
] as const;

/** Shared header, tabs, facts, and pending-changes guard for every section of a Record Group. */
export function RecordGroupLayout() {
  const { group = "" } = useParams();
  return <RecordGroupFrame key={group} name={group} />;
}

function RecordGroupFrame({ name }: { name: string }) {
  const account = useAccount();
  const { administrator } = account;
  const { path } = usePageHandle();
  const resource = useResource(`record-group/${name}`, (signal) =>
    api.getRecordGroup(name, signal),
  );
  const drafts = useDrafts();
  const pending = drafts.list.length;
  const unsaved = pending + drafts.undone;
  const hasUnsaved = unsaved > 0 || drafts.saving;
  const base = groupPath(name);
  const section = sections.find((s) => s.path === path) ?? sections[0];

  const { guard } = useUnsaved(
    !hasUnsaved
      ? undefined
      : unsaved === 0
        ? `Changes being saved to group ${plain(name)}`
        : `${unsaved === 1 ? "1 change" : `${String(unsaved)} changes`} to group ${plain(name)}`,
    base,
  );

  const gone = resource.error instanceof ApiError && resource.error.status === 404;
  const groupRole = resource.data?.role;
  const canEdit = administrator || groupRole === "editor" || groupRole === "group_admin";
  const canManage = administrator || groupRole === "group_admin";
  const allowed =
    !gone && (section.path !== "settings" || resource.data === undefined || canManage);
  const lost = useLost(allowed);

  if (gone) {
    return (
      <Page title="Record group not found">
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
          There is no record group{" "}
          <code>
            <Data value={name} />
          </code>
          , or your account cannot see it.
        </p>
        <p>
          <Link to="/record-groups">Go to record groups</Link>
        </p>
        <DraftList drafts={drafts.list} />
      </Page>
    );
  }

  if (!allowed) {
    return <NotFoundPage lost={lost} />;
  }

  const label =
    resource.data === undefined && section.adminOnly && !administrator ? "" : section.label;
  const visible = sections.filter((s) => !s.adminOnly || canManage);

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
      <nav aria-label="Record group sections">
        <ul className="tabs">
          {visible.map((s) => (
            <li key={s.path}>
              <Link
                to={groupPath(name, s.path)}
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
      <ResourceView what="the record group" resource={resource}>
        {(group) => (
          <>
            <dl className="facts">
              <div>
                <dt>Status</dt>
                <dd>
                  {group.disabled ? (
                    <Badge tone="warning">Disabled</Badge>
                  ) : (
                    <Badge tone="ok">Active</Badge>
                  )}
                </dd>
              </div>
              <div>
                <dt>Record sets</dt>
                <dd className="code">{group.rrset_count}</dd>
              </div>
              <div>
                <dt>Linked zones</dt>
                <dd className="code">{group.zone_count}</dd>
              </div>
              <div>
                <dt>Apex NS</dt>
                <dd>{group.allow_apex_ns ? "Allowed" : "Protected"}</dd>
              </div>
              <div>
                <dt>Changed</dt>
                <dd>
                  <Time value={group.updated_at} />
                </dd>
              </div>
              {group.role !== undefined && (
                <div>
                  <dt>Your role</dt>
                  <dd>{group.role}</dd>
                </div>
              )}
              {group.tenant_id !== undefined &&
                group.tenant_id !== null &&
                group.tenant_id !== "" && (
                  <div>
                    <dt>Tenant</dt>
                    <dd className="code">
                      {canSeeTenants(account) ? (
                        <Link to={tenantPath(group.tenant_id)}>{group.tenant_id}</Link>
                      ) : (
                        group.tenant_id
                      )}
                    </dd>
                  </div>
                )}
            </dl>
            {raw(group.description) !== raw("") && (
              <p className="muted">
                <Data value={group.description} />
              </p>
            )}
            {group.disabled && (
              <Notice tone="warning" title="This record group is disabled">
                <p>
                  Linked zones keep their attachment, but records from this group are excluded from
                  DNS answers until re-enabled.
                </p>
              </Notice>
            )}
            <Outlet
              context={
                {
                  group,
                  reload: resource.reload,
                  replace: resource.replace,
                  drop: resource.drop,
                  drafts,
                  discardDrafts: () => {
                    guard(drafts.clear);
                  },
                  canEdit,
                  canManage,
                } satisfies RecordGroupOutlet
              }
            />
          </>
        )}
      </ResourceView>
    </Page>
  );
}
