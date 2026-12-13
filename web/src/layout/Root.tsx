import { useEffect, useRef } from "react";
import { Outlet, useLocation } from "react-router";
import { simulated } from "../api/transport";
import { PrototypeBar } from "../mock/PrototypeBar";
import { SessionProvider } from "../session/SessionProvider";
import { NotifyProvider } from "../ui/NotifyProvider";

/**
 * What surrounds every page, with or without somebody signed in. After each navigation,
 * focus moves to the heading of the new page, so that screen readers announce it, or to the
 * field that the page marks with `data-autofocus`.
 */
export function Root() {
  const { pathname } = useLocation();
  const previous = useRef(pathname);

  useEffect(() => {
    if (previous.current === pathname) return;
    previous.current = pathname;
    const main = document.getElementById("main");
    const target =
      main?.querySelector<HTMLElement>("[data-autofocus]") ??
      main?.querySelector<HTMLElement>("h1") ??
      main;
    target?.focus();
  }, [pathname]);

  return (
    <SessionProvider>
      <NotifyProvider>
        <a className="skip-link" href="#main">
          Skip to content
        </a>
        {simulated && <PrototypeBar />}
        <Outlet />
      </NotifyProvider>
    </SessionProvider>
  );
}
