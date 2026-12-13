import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { Navigate, Outlet, useLocation } from "react-router";
import { NotFoundPage } from "../pages/NotFoundPage";
import { useSession } from "../session/context";
import { SessionProvider } from "../session/SessionProvider";
import { pageTarget, useFocusKeeper } from "../ui/focus";
import { NotifyProvider } from "../ui/NotifyProvider";
import { UnsavedProvider } from "../ui/UnsavedProvider";
import { AccountWait } from "./AccountWait";
import { useIsGuarded, usePageHandle } from "./access";
import { useExtras } from "./extras";
import { StatusSlotContext } from "./status";

/**
 * Keeps a page outside `Layout` from who may not open it: one added there and forgotten must not
 * be open to anybody. The role in a zone is only known inside the zone, so a page that asks for
 * one is refused here.
 */
function Guard() {
  const guarded = useIsGuarded();
  const { access } = usePageHandle();
  const { account } = useSession();
  const { pathname } = useLocation();
  // The pages for any account are about the session itself, and know what to do without one.
  if (guarded || access === "anyone" || access === "account") return <Outlet />;
  if (access === "administrator") {
    if (account === undefined) return <AccountWait />;
    if (account === null) return <Navigate to="/login" replace state={{ from: pathname }} />;
    if (account.administrator) return <Outlet />;
  }
  return (
    <main id="main" tabIndex={-1} className="site-main">
      <NotFoundPage />
    </main>
  );
}

/** Space between the notices fixed at the top and what receives focus below them. */
const margin = 16;

/**
 * What surrounds every page, with or without somebody signed in. After each navigation,
 * focus moves to the heading of the new page, so that screen readers announce it, or to the
 * field that the page marks with `data-autofocus`.
 */
export function Root() {
  const { pathname } = useLocation();
  const { bar } = useExtras();
  const previous = useRef(pathname);
  const notices = useRef<HTMLDivElement>(null);
  const [slot, setSlot] = useState<HTMLElement | null>(null);
  useFocusKeeper();

  useLayoutEffect(() => {
    if (previous.current === pathname) return;
    previous.current = pathname;
    pageTarget()?.focus();
  }, [pathname]);

  // The notices take more or less lines: what has focus must never be behind them.
  useEffect(() => {
    const element = notices.current;
    if (element === null) return;
    const root = document.documentElement;
    const observer = new ResizeObserver(() => {
      root.style.scrollPaddingTop = `${String(element.offsetHeight + margin)}px`;
    });
    observer.observe(element);
    return () => {
      observer.disconnect();
      root.style.scrollPaddingTop = "";
    };
  }, []);

  return (
    <SessionProvider>
      <NotifyProvider>
        <UnsavedProvider>
          <a
            className="skip-link"
            href="#main"
            onClick={(event) => {
              // The address stays the same: it is not a navigation, which the router and
              // the question about what was not saved would not know.
              event.preventDefault();
              const main = document.getElementById("main");
              main?.focus();
              main?.scrollIntoView();
            }}
          >
            Skip to content
          </a>
          <div className="notices" ref={notices}>
            {bar}
            <div ref={setSlot} />
          </div>
          <StatusSlotContext value={slot}>
            <Guard />
          </StatusSlotContext>
        </UnsavedProvider>
      </NotifyProvider>
    </SessionProvider>
  );
}
