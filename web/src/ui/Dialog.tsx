import type { ReactNode } from "react";
import { Dialog as AriaDialog, Heading, Modal, ModalOverlay } from "react-aria-components";
import { returnFocus } from "./focus";

interface DialogProps {
  title: string;
  onClose: () => void;
  /** Wide dialogs hold comparisons and forms with several columns. */
  wide?: boolean;
  /** The person must answer: Escape does not close it. */
  blocking?: boolean;
  children: ReactNode;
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
  return (
    <ModalOverlay
      isOpen
      isKeyboardDismissDisabled={blocking}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      restoreFocus={({ defaultTarget }) => {
        returnFocus(defaultTarget instanceof HTMLElement ? defaultTarget : null);
        return null;
      }}
      className="overlay"
    >
      <Modal className={wide ? "modal modal-wide" : "modal"}>
        <AriaDialog className="dialog">
          <Heading slot="title" className="dialog-title">
            {title}
          </Heading>
          {children}
        </AriaDialog>
      </Modal>
    </ModalOverlay>
  );
}
