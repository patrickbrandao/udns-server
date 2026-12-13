import { Navigate, type RouteObject } from "react-router";
import { AdministratorOnly } from "./layout/AdministratorOnly";
import { Layout } from "./layout/Layout";
import { Root } from "./layout/Root";
import { AccountPage } from "./pages/AccountPage";
import { AccessPage, AuditPage } from "./pages/AuditPage";
import { ErrorPage } from "./pages/ErrorPage";
import { LoggingPage } from "./pages/LoggingPage";
import { LoginPage } from "./pages/LoginPage";
import { LogsLayout } from "./pages/LogsLayout";
import { NewReverseZonePage } from "./pages/NewReverseZonePage";
import { NewZonePage } from "./pages/NewZonePage";
import { NotFoundPage } from "./pages/NotFoundPage";
import { PasswordPage } from "./pages/PasswordPage";
import { ServersPage } from "./pages/ServersPage";
import { SignOutPage } from "./pages/SignOutPage";
import { UserPage } from "./pages/UserPage";
import { UsersPage } from "./pages/UsersPage";
import { DnssecPage } from "./pages/zone/DnssecPage";
import { HistoryPage } from "./pages/zone/HistoryPage";
import { RecordsPage } from "./pages/zone/RecordsPage";
import { SettingsPage } from "./pages/zone/SettingsPage";
import { TsigKeysPage } from "./pages/zone/TsigKeysPage";
import { ZoneLayout } from "./pages/zone/ZoneLayout";
import { ZonesPage } from "./pages/ZonesPage";

/** Routes of the interface: every screen of specs/011. */
export const routes: RouteObject[] = [
  {
    element: <Root />,
    errorElement: <ErrorPage />,
    children: [
      { path: "/login", element: <LoginPage /> },
      { path: "/password", element: <PasswordPage /> },
      { path: "/sign-out", element: <SignOutPage /> },
      {
        path: "/",
        element: <Layout />,
        children: [
          { index: true, element: <Navigate to="/zones" replace /> },
          { path: "zones", element: <ZonesPage /> },
          {
            path: "zones/:zone",
            element: <ZoneLayout />,
            children: [
              { index: true, element: <RecordsPage /> },
              { path: "dnssec", element: <DnssecPage /> },
              { path: "history", element: <HistoryPage /> },
              { path: "tsig-keys", element: <TsigKeysPage /> },
              { path: "settings", element: <SettingsPage /> },
            ],
          },
          { path: "account", element: <AccountPage /> },
          {
            element: <AdministratorOnly />,
            children: [
              { path: "zones/new", element: <NewZonePage /> },
              { path: "zones/new-reverse", element: <NewReverseZonePage /> },
              { path: "users", element: <UsersPage /> },
              { path: "users/:user", element: <UserPage /> },
              { path: "servers", element: <ServersPage /> },
              {
                path: "logs",
                element: <LogsLayout />,
                children: [
                  { index: true, element: <LoggingPage /> },
                  { path: "audit", element: <AuditPage /> },
                  { path: "access", element: <AccessPage /> },
                ],
              },
            ],
          },
          { path: "*", element: <NotFoundPage /> },
        ],
      },
    ],
  },
];
