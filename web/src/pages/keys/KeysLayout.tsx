import { Link, Outlet } from "react-router";
import { api } from "../../api/client";
import type { KeysSummary } from "../../api/types";
import { useResource } from "../../hooks/useResource";
import { usePageHandle } from "../../layout/access";
import { Page } from "../../layout/Page";
import { useAccount } from "../../session/context";
import { ResourceView } from "../../ui/Async";
import { NotFoundPage } from "../NotFoundPage";
import type { KeysOutlet } from "./context";

interface KeySection {
  path: string;
  to: string;
  label: string;
  visible: (summary: KeysSummary, administrator: boolean) => boolean;
}

const sections: readonly KeySection[] = [
  { path: "", to: "/keys", label: "DNSSEC Keys", visible: () => true },
  {
    path: "tsig",
    to: "/keys/tsig",
    label: "TSIG Keys",
    visible: (summary) => summary.tsig.accessible,
  },
  {
    path: "zone-certificates",
    to: "/keys/zone-certificates",
    label: "Zone Certificates",
    visible: () => true,
  },
  {
    path: "managed",
    to: "/keys/managed",
    label: "Managed Keys",
    visible: () => true,
  },
  {
    path: "tls",
    to: "/keys/tls",
    label: "Server TLS & ACME",
    visible: (summary, admin) => admin && summary.tls !== null,
  },
  {
    path: "system",
    to: "/keys/system",
    label: "System Keys",
    visible: (summary, admin) => admin && summary.system !== null,
  },
];

/** Unified Keys layout showing only the key tabs permitted for the signed-in account (specs/020). */
export function KeysLayout() {
  const account = useAccount();
  const { path } = usePageHandle();
  const resource = useResource("keys/summary", (signal) => api.keysSummary(signal));
  const current = sections.find((s) => s.path === path);
  const summary = resource.data;

  // Fail closed on restricted sub-tabs once summary is loaded.
  if (
    summary !== undefined &&
    current !== undefined &&
    !current.visible(summary, account.administrator)
  ) {
    return <NotFoundPage />;
  }

  // Wait before announcing restricted tab titles until summary confirms visibility.
  const waitingTitle = summary === undefined && path !== "" ? "Keys" : (current?.label ?? "Keys");

  return (
    <Page title={waitingTitle}>
      <ResourceView what="the keys summary" resource={resource}>
        {(loaded) => {
          const allowed = sections.filter((s) => s.visible(loaded, account.administrator));
          return (
            <>
              <nav aria-label="Key sections">
                <ul className="tabs">
                  {allowed.map((s) => (
                    <li key={s.to}>
                      <Link
                        to={s.to}
                        className="tab"
                        aria-current={s === current ? "page" : undefined}
                      >
                        {s.label}
                      </Link>
                    </li>
                  ))}
                </ul>
              </nav>
              <Outlet
                context={
                  {
                    summary: loaded,
                    reloadSummary: resource.reload,
                  } satisfies KeysOutlet
                }
              />
            </>
          );
        }}
      </ResourceView>
    </Page>
  );
}
