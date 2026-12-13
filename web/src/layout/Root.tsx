import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { Outlet, useLocation } from "react-router";
import { SessionProvider } from "../session/SessionProvider";
import { pageTarget, useFocusKeeper } from "../ui/focus";
import { NotifyProvider } from "../ui/NotifyProvider";
import { UnsavedProvider } from "../ui/UnsavedProvider";
import { useExtras } from "./extras";
import { StatusSlotContext } from "./status";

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
            <Outlet />
          </StatusSlotContext>
        </UnsavedProvider>
      </NotifyProvider>
    </SessionProvider>
  );
}
