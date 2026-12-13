import { useEffect, type ReactNode } from "react";
import { Dialog as AriaDialog, Heading, Modal, ModalOverlay } from "react-aria-components";

interface DialogProps {
  title: string;
  onClose: () => void;
  /** Wide dialogs hold comparisons and forms with several columns. */
  wide?: boolean;
  /** The person must answer: Escape does not close it. */
  blocking?: boolean;
  children: ReactNode;
}

/** A modal dialog, open while it is on the page. Focus goes back to what opened it. */
export function Dialog({ title, onClose, wide = false, blocking = false, children }: DialogProps) {
  useEffect(
    () => () => {
      // What opened the dialog may be gone, as the row of a deleted item.
      setTimeout(() => {
        if (document.activeElement === document.body) {
          document.querySelector<HTMLElement>("#main h1")?.focus();
        }
      }, 50);
    },
    [],
  );
  return (
    <ModalOverlay
      isOpen
      isKeyboardDismissDisabled={blocking}
      onOpenChange={(open) => {
        if (!open) onClose();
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
