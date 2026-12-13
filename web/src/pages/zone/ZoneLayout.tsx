import { useEffect } from "react";
import { Link, NavLink, Outlet, useBlocker, useLocation, useParams } from "react-router";
import { api, ApiError } from "../../api/client";
import { useResource } from "../../hooks/useResource";
import { Page } from "../../layout/Page";
import { ResourceView } from "../../ui/Async";
import { Button } from "../../ui/Button";
import { Dialog } from "../../ui/Dialog";
import { DnssecBadge } from "../../ui/DnssecBadge";
import { Notice } from "../../ui/Notice";
import { Time } from "../../ui/Timestamp";
import type { ZoneOutlet } from "./context";
import { useDrafts } from "./drafts";
import { zonePath } from "./path";

const sections = [
  { path: "", label: "Records" },
  { path: "dnssec", label: "DNSSEC" },
  { path: "history", label: "History" },
  { path: "tsig-keys", label: "TSIG keys", needs: "editor" },
  { path: "settings", label: "Settings", needs: "administrator" },
] as const;

/** Heading, sections and notices shared by every page of a zone. */
export function ZoneLayout() {
  const { zone = "" } = useParams();
  // Another zone starts from scratch: pending changes never move between zones.
  return <ZoneFrame key={zone} name={zone} />;
}

function ZoneFrame({ name }: { name: string }) {
  const { pathname } = useLocation();
  const resource = useResource(`zone/${name}`, (signal) => api.zone(name, signal));
  const drafts = useDrafts();
  const pending = drafts.list.length;
  const base = zonePath(name);
  const section =
    sections.find((s) => s.path !== "" && pathname.endsWith(`/${s.path}`)) ?? sections[0];

  const blocker = useBlocker(
    ({ nextLocation }) =>
      pending > 0 &&
      nextLocation.pathname !== base &&
      !nextLocation.pathname.startsWith(`${base}/`),
  );
  useEffect(() => {
    if (pending === 0) return;
    const warn = (event: BeforeUnloadEvent) => {
      event.preventDefault();
    };
    window.addEventListener("beforeunload", warn);
    return () => {
      window.removeEventListener("beforeunload", warn);
    };
  }, [pending]);

  if (resource.error instanceof ApiError && resource.error.status === 404) {
    return (
      <Page title="Zone not found">
        <p>
          There is no zone <code>{name}</code>, or your account cannot see it.
        </p>
        <p>
          <Link to="/zones">Go to the zones</Link>
        </p>
      </Page>
    );
  }

  const role = resource.data?.role;
  const canAdminister = role === "administrator";
  const canEdit = canAdminister || role === "editor";
  const visible = sections.filter(
    (s) => !("needs" in s) || (s.needs === "administrator" ? canAdminister : canEdit),
  );
  return (
    <Page
      title={`${name} ${section.label}`}
      heading={
        <>
          <span className="code">{name}</span> <span className="h1-section">{section.label}</span>
        </>
      }
    >
      <nav aria-label="Zone sections">
        <ul className="tabs">
          {visible.map((s) => (
            <li key={s.path}>
              <NavLink to={zonePath(name, s.path)} end className="tab">
                {s.label}
                {s.path === "" && pending > 0 && ` (${String(pending)} pending)`}
              </NavLink>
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
                  {canAdminister && <Link to={zonePath(name, "settings")}>Change it</Link>}
                </p>
              </Notice>
            )}
            {section.path === "" && zone.stale_challenges.length > 0 && (
              <Notice tone="warning" title="ACME challenges left behind">
                <p>
                  {zone.stale_challenges.length === 1
                    ? "One TXT record"
                    : `${String(zone.stale_challenges.length)} TXT records`}{" "}
                  in <code>_acme-challenge</code> is older than 24 hours. Delete it if the client
                  that created it has finished.{" "}
                  <Link to={`${base}?name=_acme-challenge&type=TXT`}>Show it</Link>
                </p>
              </Notice>
            )}
            <Outlet
              context={
                {
                  zone,
                  reload: resource.reload,
                  replace: resource.replace,
                  drafts,
                  canEdit,
                  canAdminister,
                } satisfies ZoneOutlet
              }
            />
          </>
        )}
      </ResourceView>
      {blocker.state === "blocked" && (
        <Dialog
          title="Leave without saving?"
          onClose={() => {
            blocker.reset();
          }}
        >
          <p>
            {pending === 1 ? "One change" : `${String(pending)} changes`} to <code>{name}</code>{" "}
            will be lost.
          </p>
          <div className="dialog-actions">
            <Button
              onPress={() => {
                blocker.reset();
              }}
            >
              Stay here
            </Button>
            <Button
              look="danger"
              onPress={() => {
                blocker.proceed();
              }}
            >
              Discard and leave
            </Button>
          </div>
        </Dialog>
      )}
    </Page>
  );
}
