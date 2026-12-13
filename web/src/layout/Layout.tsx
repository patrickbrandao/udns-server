import { Link, Navigate, NavLink, Outlet, useLocation } from "react-router";
import { navItems } from "../navigation";
import { NotFoundPage } from "../pages/NotFoundPage";
import { useSession } from "../session/context";
import { LoadError, Loading } from "../ui/Async";
import { accountMayOpen, useAccess } from "./access";
import { SessionExpired } from "./SessionExpired";
import { StatusBanner } from "./StatusBanner";
import { StatusProvider } from "./StatusProvider";

/** Frame of the pages that need an account: header, main navigation and server state. */
export function Layout() {
  const { account, error, retry, expired } = useSession();
  const location = useLocation();
  const access = useAccess();

  if (account === undefined) {
    return (
      <main id="main" tabIndex={-1} className="site-main">
        {error === undefined ? (
          <Loading what="your account" />
        ) : (
          <LoadError what="your account" error={error} onRetry={retry} />
        )}
      </main>
    );
  }
  if (account === null) {
    return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />;
  }
  if (account.must_change_password) {
    return <Navigate to="/password" replace />;
  }
  return (
    <StatusProvider>
      <header className="site-header">
        <NavLink to="/zones" className="brand">
          udns-server
        </NavLink>
        <nav aria-label="Main">
          <ul className="nav-list">
            {navItems
              .filter((item) => !item.administrator || account.administrator)
              .map((item) => (
                <li key={item.to}>
                  <NavLink to={item.to} className="nav-link">
                    {item.label}
                  </NavLink>
                </li>
              ))}
          </ul>
        </nav>
        <div className="site-account">
          <NavLink
            to="/account"
            className="nav-link"
            aria-label={`Your account, ${account.username}`}
          >
            {account.username}
          </NavLink>
          <Link to="/sign-out" className="button button-plain button-small">
            Sign out
          </Link>
        </div>
      </header>
      <StatusBanner />
      <main id="main" tabIndex={-1} className="site-main">
        {/* Who types an address sees the same as for one that does not exist. */}
        {accountMayOpen(access, account) ? <Outlet /> : <NotFoundPage />}
      </main>
      {expired && <SessionExpired account={account} />}
    </StatusProvider>
  );
}
