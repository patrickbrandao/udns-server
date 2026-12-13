import { useMemo, useRef, useState, type ReactNode } from "react";
import { useBlocker } from "react-router";
import { Button } from "./Button";
import { Dialog } from "./Dialog";
import { UnsavedContext, type Unsaved, type UnsavedRegistry } from "./unsaved";

interface Question {
  lost: string[];
  /** Undefined when what loses it is a navigation, which the router is holding. */
  discard?: () => void;
}

/** Knows everything that was typed and not saved, and asks before any of it is lost. */
export function UnsavedProvider({ children }: { children: ReactNode }) {
  const items = useRef(new Set<Unsaved>());
  const [question, setQuestion] = useState<Question>();
  const blocker = useBlocker(({ nextLocation: { pathname } }) => {
    const lost = [...items.current]
      .filter(({ within }) => pathname !== within && !pathname.startsWith(`${within}/`))
      .map(({ what }) => what);
    if (lost.length === 0) return false;
    setQuestion({ lost });
    return true;
  });
  const registry = useMemo<UnsavedRegistry>(() => {
    const ask = (lost: string[], discard: () => void) => {
      setQuestion({ lost, discard });
    };
    return {
      ask,
      add: (item) => {
        items.current.add(item);
        return () => {
          items.current.delete(item);
        };
      },
      guardAll: (discard) => {
        const lost = [...items.current].map(({ what }) => what);
        if (lost.length === 0) discard();
        else ask(lost, discard);
      },
      forget: () => {
        items.current.clear();
      },
    };
  }, []);

  const keep = () => {
    setQuestion(undefined);
    blocker.reset?.();
  };
  return (
    <UnsavedContext value={registry}>
      {children}
      {question !== undefined && (
        <Dialog title="Discard what was not saved?" onClose={keep}>
          <p>This will be lost:</p>
          <ul className="lost">
            {question.lost.map((what) => (
              <li key={what}>{what}</li>
            ))}
          </ul>
          <div className="dialog-actions">
            <Button onPress={keep}>Keep editing</Button>
            <Button
              look="danger"
              onPress={() => {
                setQuestion(undefined);
                if (question.discard) question.discard();
                else blocker.proceed?.();
              }}
            >
              Discard
            </Button>
          </div>
        </Dialog>
      )}
    </UnsavedContext>
  );
}
