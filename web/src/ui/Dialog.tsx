import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { Dialog as AriaDialog, Heading, Modal, ModalOverlay } from "react-aria-components";
import { phrase, type Phrase } from "./Data";
import { usePlace, type Layer } from "./dialogs";
import { placeToReturn, returnFocus } from "./focus";

interface DialogProps {
  title: Phrase;
  onClose: () => void;
  /** Wide dialogs hold comparisons and forms with several columns. */
  wide?: boolean;
  /** The person must answer: Escape does not close it. */
  blocking?: boolean;
  /** Which one is in front when there are several: see `dialogs.ts`. */
  layer?: Layer;
  children: ReactNode;
}

/** What had the focus before each dialog, from the nearest to the farthest. */
const openers = new WeakMap<Element, HTMLElement[]>();

/**
 * What has the focus now and, when it is inside another dialog, what opened that one: a dialog
 * that takes the place of another, as the one of a new token, is closed over the page.
 */
function findOpeners(): HTMLElement[] {
  const at = document.activeElement;
  if (!(at instanceof HTMLElement) || at === document.body) return [];
  const around = at.closest('[role="dialog"]');
  return [at, ...((around && openers.get(around)) ?? [])];
}

/**
 * A modal dialog, open while it is on the page. Focus goes back to what opened it or, when
 * that is gone, as the row of a deleted item, to the heading of the page. There is only one at a
 * time: the others wait for it to close, with what they have.
 *
 * react-aria decides when the focus goes back, one frame after the dialog leaves, and calls
 * `restoreFocus` in that frame. Moving it from anywhere else would be a race against the
 * frame, which takes long to come on a busy machine.
 */
export function Dialog({
  title,
  onClose,
  wide = false,
  blocking = false,
  layer = "page",
  children,
}: DialogProps) {
  const [opened] = useState(findOpeners);
  const box = useRef<HTMLElement>(null);
  // Always the same: react-aria gives the focus to the window again when it gets another one.
  const remember = useCallback(
    (element: HTMLElement | null) => {
      box.current = element;
      if (element !== null) openers.set(element, opened);
    },
    [opened],
  );
  const place = usePlace(layer);
  const inside = useRef<HTMLElement>(null);
  // A window that comes back to the front takes the focus where it was in it, whatever was open
  // in the meantime.
  useEffect(() => {
    const element = box.current;
    if (place !== "front" || element === null) return;
    const last = inside.current;
    if (!element.contains(document.activeElement))
      (last !== null && element.contains(last) ? last : element).focus();
    const note = () => {
      if (document.activeElement instanceof HTMLElement) inside.current = document.activeElement;
    };
    note();
    element.addEventListener("focusin", note);
    return () => {
      element.removeEventListener("focusin", note);
    };
  }, [place]);
  if (place === "waiting") return null;
  return (
    <ModalOverlay
      isOpen
      isKeyboardDismissDisabled={blocking}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      restoreFocus={({ defaultTarget }) => {
        returnFocus(placeToReturn([defaultTarget, ...opened]));
        return null;
      }}
      className="overlay"
      style={{ display: place === "behind" ? "none" : undefined }}
    >
      <Modal className={wide ? "modal modal-wide" : "modal"}>
        <AriaDialog className="dialog" ref={remember}>
          <Heading slot="title" className="dialog-title">
            {phrase(title)}
          </Heading>
          {children}
        </AriaDialog>
      </Modal>
    </ModalOverlay>
  );
}
