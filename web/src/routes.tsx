import type { ReactElement } from "react";
import { Navigate, type RouteObject } from "react-router";
import type { Access, FrameHandle, PageHandle } from "./layout/access";
import { Layout } from "./layout/Layout";
import { Root } from "./layout/Root";
import { AccountPage } from "./pages/AccountPage";
import { AccessPage, AuditPage } from "./pages/AuditPage";
import { ErrorPage } from "./pages/ErrorPage";
import { GroupHistoryPage } from "./pages/groups/GroupHistoryPage";
import { GroupRecordsPage } from "./pages/groups/GroupRecordsPage";
import { GroupSettingsPage } from "./pages/groups/GroupSettingsPage";
import { GroupZonesPage } from "./pages/groups/GroupZonesPage";
import { RecordGroupLayout } from "./pages/groups/RecordGroupLayout";
import { RecordGroupsPage } from "./pages/groups/RecordGroupsPage";
import { DnssecKeysInventoryPage } from "./pages/keys/DnssecKeysInventoryPage";
import { KeysLayout } from "./pages/keys/KeysLayout";
import { ManagedKeysPage } from "./pages/keys/ManagedKeysPage";
import { SystemKeysPage } from "./pages/keys/SystemKeysPage";
import { TlsKeysPage } from "./pages/keys/TlsKeysPage";
import { TsigKeysInventoryPage } from "./pages/keys/TsigKeysInventoryPage";
import { ZoneCertificatesPage } from "./pages/keys/ZoneCertificatesPage";
import { LoggingPage } from "./pages/LoggingPage";
import { LoginPage } from "./pages/LoginPage";
import { LogsLayout } from "./pages/LogsLayout";
import { NewReverseZonePage } from "./pages/NewReverseZonePage";
import { NewZonePage } from "./pages/NewZonePage";
import { NotFoundPage } from "./pages/NotFoundPage";
import { PageError, SectionError } from "./pages/PageError";
import { PasswordPage } from "./pages/PasswordPage";
import { QueriesPage } from "./pages/QueriesPage";
import { SearchPage } from "./pages/SearchPage";
import { ServersPage } from "./pages/ServersPage";
import { SignOutPage } from "./pages/SignOutPage";
import { TenantPage } from "./pages/TenantPage";
import { TenantsPage } from "./pages/TenantsPage";
import { TreePage } from "./pages/TreePage";
import { UserPage } from "./pages/UserPage";
import { UsersPage } from "./pages/UsersPage";
import { CertificatePage } from "./pages/zone/CertificatePage";
import { DnssecPage } from "./pages/zone/DnssecPage";
import { GeneratePage } from "./pages/zone/GeneratePage";
import { HistoryPage } from "./pages/zone/HistoryPage";
import { RecordsPage } from "./pages/zone/RecordsPage";
import { SettingsPage } from "./pages/zone/SettingsPage";
import { TransfersPage } from "./pages/zone/TransfersPage";
import { TsigKeysPage } from "./pages/zone/TsigKeysPage";
import { ViewsPage } from "./pages/zone/ViewsPage";
import { ZoneLayout } from "./pages/zone/ZoneLayout";
import { ZonesPage } from "./pages/ZonesPage";

/** A page and who it is for. An empty path is the address of the parent route. */
function page(path: string, access: Access, element: ReactElement): RouteObject {
  const handle: PageHandle = { access, path };
  return { ...(path === "" ? { index: true } : { path }), element, handle };
}

/** Shows the error of any of these pages in its place, and leaves what is around it. */
function contained(errorElement: ReactElement, children: RouteObject[]): RouteObject {
  return { errorElement, children };
}

/**
 * Routes of the interface: every screen of specs/011. A new page also needs its rule in
 * `scripts/browser/screens.mjs`: the browser test fails without it.
 */
export const routes: RouteObject[] = [
  {
    element: <Root />,
    errorElement: <ErrorPage />,
    children: [
      page("/login", "anyone", <LoginPage />),
      page("/password", "account", <PasswordPage />),
      page("/sign-out", "account", <SignOutPage />),
      {
        path: "/",
        element: <Layout />,
        handle: { guards: true } satisfies FrameHandle,
        children: [
          contained(<PageError />, [
            page("", "account", <Navigate to="/zones" replace />),
            page("zones", "account", <ZonesPage />),
            page("tree", "account", <TreePage />),
            page("search", "account", <SearchPage />),
            page("zones/new", "tenant-admin", <NewZonePage />),
            page("zones/new-reverse", "tenant-admin", <NewReverseZonePage />),
            {
              path: "zones/:zone",
              element: <ZoneLayout />,
              children: [
                contained(<SectionError />, [
                  page("", "zone-viewer", <RecordsPage />),
                  page("generate", "zone-viewer", <GeneratePage />),
                  page("views", "zone-viewer", <ViewsPage />),
                  page("dnssec", "zone-viewer", <DnssecPage />),
                  page("certificate", "zone-viewer", <CertificatePage />),
                  page("transfers", "zone-viewer", <TransfersPage />),
                  page("history", "zone-viewer", <HistoryPage />),
                  page("tsig-keys", "zone-editor", <TsigKeysPage />),
                  page("settings", "zone-administrator", <SettingsPage />),
                ]),
              ],
            },
            page("record-groups", "account", <RecordGroupsPage />),
            {
              path: "record-groups/:group",
              element: <RecordGroupLayout />,
              children: [
                contained(<SectionError />, [
                  page("", "account", <GroupRecordsPage />),
                  page("zones", "account", <GroupZonesPage />),
                  page("history", "account", <GroupHistoryPage />),
                  page("settings", "account", <GroupSettingsPage />),
                ]),
              ],
            },
            page("tenants", "tenant-member", <TenantsPage />),
            page("tenants/:tenant", "tenant-member", <TenantPage />),
            {
              path: "keys",
              element: <KeysLayout />,
              children: [
                contained(<SectionError />, [
                  page("", "account", <DnssecKeysInventoryPage />),
                  page("tsig", "account", <TsigKeysInventoryPage />),
                  page("zone-certificates", "account", <ZoneCertificatesPage />),
                  page("managed", "account", <ManagedKeysPage />),
                  page("tls", "administrator", <TlsKeysPage />),
                  page("system", "administrator", <SystemKeysPage />),
                ]),
              ],
            },
            page("account", "account", <AccountPage />),
            page("users", "administrator", <UsersPage />),
            page("users/:user", "administrator", <UserPage />),
            page("servers", "administrator", <ServersPage />),
            {
              path: "logs",
              element: <LogsLayout />,
              children: [
                page("", "administrator", <LoggingPage />),
                page("queries", "administrator", <QueriesPage />),
                page("audit", "administrator", <AuditPage />),
                page("access", "administrator", <AccessPage />),
              ],
            },
            page("*", "account", <NotFoundPage />),
          ]),
        ],
      },
    ],
  },
];
