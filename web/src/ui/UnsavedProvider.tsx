import { useLayoutEffect, useState, useSyncExternalStore, type ReactNode } from "react";
import { useBlocker } from "react-router";
import { Button } from "./Button";
import { Dialog } from "./Dialog";
import type { Layer } from "./dialogs";
import { isLost, UnsavedContext, type Unsaved, type UnsavedRegistry } from "./unsaved";

function warnBeforeUnload(event: BeforeUnloadEvent) {
  event.preventDefault();
}

interface Question {
  lost: string[];
  /** Undefined when what loses it is a navigation, which the router is holding. */
  discard?: () => void;
  /** Runs right before `blocker.proceed()` when discarding a blocked navigation. */
  onProceed?: () => void;
  layer: Layer;
}

type Store = Pick<UnsavedRegistry, "add" | "list" | "subscribe" | "forget">;

function createStore(): Store {
  let items: readonly Unsaved[] = [];
  const listeners = new Set<() => void>();
  const change = (next: readonly Unsaved[]) => {
    items = next;
    for (const listener of listeners) listener();
  };
  return {
    add: (item) => {
      change([...items, item]);
      return () => {
        change(items.filter((each) => each !== item));
      };
    },
    list: () => items,
    subscribe: (listener) => {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    forget: () => {
      change([]);
    },
  };
}

/** Knows everything that was typed and not saved, and asks before any of it is lost. */
export function UnsavedProvider({ children }: { children: ReactNode }) {
  const [question, setQuestion] = useState<Question>();
  const [registry] = useState<UnsavedRegistry>(() => {
    const store = createStore();
    return {
      ...store,
      ask: (lost, discard) => {
        setQuestion({ lost, discard, layer: "page" });
      },
      guardAll: (discard) => {
        const lost = store.list().map(({ what }) => what);
        if (lost.length === 0) discard();
        else setQuestion({ lost, discard, layer: "session question" });
      },
    };
  });
  const hasUnsaved = useSyncExternalStore(registry.subscribe, () => registry.list().length > 0);
  useLayoutEffect(() => {
    if (!hasUnsaved) return;
    window.addEventListener("beforeunload", warnBeforeUnload);
    return () => {
      window.removeEventListener("beforeunload", warnBeforeUnload);
    };
  }, [hasUnsaved]);

  const blocker = useBlocker(({ nextLocation: { pathname, search } }) => {
    const matched = registry.list().filter((item) => isLost(item, pathname, search));
    if (matched.length === 0) return false;
    const lost = matched.map(({ what }) => what);
    const callbacks = matched.flatMap(({ onDiscard }) => (onDiscard ? [onDiscard] : []));
    setQuestion({
      lost,
      ...(callbacks.length > 0
        ? {
            onProceed: () => {
              for (const fn of callbacks) fn({ pathname, search });
            },
          }
        : {}),
      layer: "page",
    });
    return true;
  });

  const keep = () => {
    setQuestion(undefined);
    blocker.reset?.();
  };
  return (
    <UnsavedContext value={registry}>
      {children}
      {question !== undefined && (
        <Dialog
          // One that takes the place of another, behind the window of the session, is another window.
          key={question.layer}
          title="Discard what was not saved?"
          layer={question.layer}
          onClose={keep}
        >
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
                if (question.discard) {
                  question.discard();
                } else {
                  question.onProceed?.();
                  blocker.proceed?.();
                }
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
