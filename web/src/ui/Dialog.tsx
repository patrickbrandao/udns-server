import { useState, type ReactNode } from "react";
import { Dialog as AriaDialog, Heading, Modal, ModalOverlay } from "react-aria-components";
import { phrase, type Phrase } from "./Data";
import { returnFocus } from "./focus";

interface DialogProps {
  title: Phrase;
  onClose: () => void;
  /** Wide dialogs hold comparisons and forms with several columns. */
  wide?: boolean;
  /** The person must answer: Escape does not close it. */
  blocking?: boolean;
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
 * that is gone, as the row of a deleted item, to the heading of the page.
 *
 * react-aria decides when the focus goes back, one frame after the dialog leaves, and calls
 * `restoreFocus` in that frame. Moving it from anywhere else would be a race against the
 * frame, which takes long to come on a busy machine.
 */
export function Dialog({ title, onClose, wide = false, blocking = false, children }: DialogProps) {
  const [opened] = useState(findOpeners);
  return (
    <ModalOverlay
      isOpen
      isKeyboardDismissDisabled={blocking}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      restoreFocus={({ defaultTarget }) => {
        // The body has the focus when nothing else has: it is no place to go back to.
        const places = [defaultTarget, ...opened].filter((p) => p instanceof HTMLElement);
        returnFocus(places.find((p) => p !== document.body && p.isConnected) ?? null);
        return null;
      }}
      className="overlay"
    >
      <Modal className={wide ? "modal modal-wide" : "modal"}>
        <AriaDialog
          className="dialog"
          ref={(element) => {
            if (element !== null) openers.set(element, opened);
          }}
        >
          <Heading slot="title" className="dialog-title">
            {phrase(title)}
          </Heading>
          {children}
        </AriaDialog>
      </Modal>
    </ModalOverlay>
  );
}
