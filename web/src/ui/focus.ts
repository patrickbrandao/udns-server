import { useEffect } from "react";

/** Where focus goes on a page when nothing more precise applies: its field or its heading. */
export function pageTarget(): HTMLElement | null {
  const main = document.getElementById("main");
  return (
    main?.querySelector<HTMLElement>("[data-autofocus]") ??
    main?.querySelector<HTMLElement>("h1") ??
    main
  );
}

/**
 * The first of these that the focus can go back to. The body has the focus when nothing else
 * has: it is no place to go back to, whether or not react-aria offers it.
 */
export function placeToReturn(places: unknown[]): HTMLElement | null {
  const elements = places.filter((place) => place instanceof HTMLElement);
  return elements.find((element) => element !== document.body && element.isConnected) ?? null;
}

/**
 * Gives the focus back after a dialog, to the element or, when it is gone, to the page.
 *
 * While a dialog is open react-aria makes everything else `inert`, and takes that away in an
 * effect that React may run after the frame in which the focus goes back: it does so when
 * the dialog closes at the end of a request. Browsers ignore the focus on an inert element,
 * so this waits for the attribute to leave, and not for any length of time. Whoever takes
 * the focus meanwhile, as another dialog, keeps it.
 */
export function returnFocus(target: HTMLElement | null): void {
  const give = () => {
    if (document.activeElement !== document.body) return;
    (target?.isConnected ? target : pageTarget())?.focus();
  };
  const waits = () => (target?.isConnected ? target : pageTarget())?.closest("[inert]") != null;
  if (!waits()) {
    give();
    return;
  }
  const stop = () => {
    observer.disconnect();
    document.removeEventListener("focusin", stop);
  };
  const observer = new MutationObserver(() => {
    if (waits()) return;
    stop();
    give();
  });
  observer.observe(document.body, { attributeFilter: ["inert"], subtree: true });
  document.addEventListener("focusin", stop);
}

/**
 * Finds another place for the focus when the element that has it leaves the page, as the
 * button that saved the last change or the row that was deleted. Browsers give it to the
 * body, where a screen reader loses the place. It goes to the nearest part of the page that
 * is still there and has a name, or to the heading of the page.
 *
 * What is inside a dialog is left out: react-aria keeps the focus there, and decides where
 * it goes when the dialog closes (see Dialog).
 */
export function useFocusKeeper(): void {
  useEffect(() => {
    /** The element that received focus last and everything around it, from the inside out. */
    let path: Element[] = [];
    const remember = ({ target }: FocusEvent) => {
      path = [];
      if (!(target instanceof Element) || target.closest('[role="dialog"]') !== null) return;
      for (let at: Element | null = target; at !== null; at = at.parentElement) path.push(at);
    };
    // Runs after each change of the page and before anything else: there is no wait.
    const observer = new MutationObserver(() => {
      const [last] = path;
      if (last === undefined || last.isConnected) return;
      const around = path.find((element) => element.isConnected);
      path = [];
      if (document.activeElement !== document.body) return;
      const place = around?.closest<HTMLElement>("#main :is(section, table, .more)");
      if (place) place.tabIndex = -1;
      // The page stays where it is: the person is still reading that part.
      (place ?? pageTarget())?.focus({ preventScroll: true });
    });
    document.addEventListener("focusin", remember);
    observer.observe(document.body, { childList: true, subtree: true });
    return () => {
      document.removeEventListener("focusin", remember);
      observer.disconnect();
    };
  }, []);
}
