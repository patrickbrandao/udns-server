import { useEffect, useRef } from "react";
import { RouterProvider } from "react-aria-components";
import { NavLink, Outlet, useHref, useLocation, useNavigate } from "react-router";
import { navItems } from "../navigation";

/**
 * Frame of every page: skip link, header with the main navigation and the main region.
 * After each navigation, focus moves to the heading of the new page, so that screen
 * readers announce it.
 */
export function Layout() {
  const navigate = useNavigate();
  const { pathname } = useLocation();
  const mainRef = useRef<HTMLElement>(null);
  const firstRender = useRef(true);

  useEffect(() => {
    if (firstRender.current) {
      firstRender.current = false;
      return;
    }
    const main = mainRef.current;
    const heading = main?.querySelector<HTMLElement>("h1");
    (heading ?? main)?.focus();
  }, [pathname]);

  return (
    <RouterProvider
      navigate={(to) => {
        void navigate(to);
      }}
      useHref={useHref}
    >
      <a className="skip-link" href="#main">
        Skip to content
      </a>
      <header className="site-header">
        <NavLink to="/" className="brand" end>
          udns-server
        </NavLink>
        <nav aria-label="Main">
          <ul className="nav-list">
            {navItems.map((item) => (
              <li key={item.to}>
                <NavLink to={item.to} className="nav-link" end={item.to === "/"}>
                  {item.label}
                </NavLink>
              </li>
            ))}
          </ul>
        </nav>
      </header>
      <main id="main" ref={mainRef} tabIndex={-1} className="site-main">
        <Outlet />
      </main>
    </RouterProvider>
  );
}
