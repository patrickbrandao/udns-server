import { Link, Outlet } from "react-router";
import { usePageHandle } from "../layout/access";
import { Page } from "../layout/Page";

const sections = [
  { path: "", to: "/logs", label: "Query logging and debug" },
  { path: "queries", to: "/logs/queries", label: "Logged queries" },
  { path: "audit", to: "/logs/audit", label: "Audit" },
  { path: "access", to: "/logs/access", label: "Access" },
];

export function LogsLayout() {
  const { path } = usePageHandle();
  const section = sections.find((s) => s.path === path);
  return (
    <Page title={section?.label ?? "Logs"}>
      <nav aria-label="Log sections">
        <ul className="tabs">
          {sections.map((s) => (
            <li key={s.to}>
              <Link to={s.to} className="tab" aria-current={s === section ? "page" : undefined}>
                {s.label}
              </Link>
            </li>
          ))}
        </ul>
      </nav>
      <Outlet />
    </Page>
  );
}
