import { NavLink, Outlet, useLocation } from "react-router";
import { Page } from "../layout/Page";

const sections = [
  { to: "/logs", label: "Query logging and debug" },
  { to: "/logs/audit", label: "Audit" },
  { to: "/logs/access", label: "Access" },
];

export function LogsLayout() {
  const { pathname } = useLocation();
  const current = sections.find((s) => s.to === pathname)?.label ?? "Logs";
  return (
    <Page title={current}>
      <nav aria-label="Log sections">
        <ul className="tabs">
          {sections.map((s) => (
            <li key={s.to}>
              <NavLink to={s.to} end className="tab">
                {s.label}
              </NavLink>
            </li>
          ))}
        </ul>
      </nav>
      <Outlet />
    </Page>
  );
}
