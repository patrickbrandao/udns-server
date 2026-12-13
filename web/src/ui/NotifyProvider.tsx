import { useCallback, useEffect, useState, type ReactNode } from "react";
import { followMessage } from "../layout/bars";
import { Button } from "./Button";
import { phrase, type Phrase } from "./Data";
import { Icon } from "./Icon";
import { NotifyContext } from "./notifications";

export function NotifyProvider({ children }: { children: ReactNode }) {
  const [message, setMessage] = useState<{ text: Phrase; id: number }>();
  const notify = useCallback((text: Phrase) => {
    setMessage((previous) => ({ text, id: (previous?.id ?? 0) + 1 }));
  }, []);

  useEffect(() => {
    if (message === undefined) return;
    const timer = setTimeout(() => {
      setMessage(undefined);
    }, 8000);
    return () => {
      clearTimeout(timer);
    };
  }, [message]);

  return (
    <NotifyContext value={notify}>
      {children}
      <div className="toasts" ref={followMessage}>
        <div role="status">
          {message !== undefined && (
            <p key={message.id} className="toast">
              <Icon name="ok" />
              {phrase(message.text)}
            </p>
          )}
        </div>
        {message !== undefined && (
          <Button
            small
            look="quiet"
            onPress={() => {
              setMessage(undefined);
            }}
          >
            Dismiss
          </Button>
        )}
      </div>
    </NotifyContext>
  );
}
