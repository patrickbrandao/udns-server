import { useState, useSyncExternalStore, type ReactNode } from "react";
import type { SyncState } from "../api/types";
import { useSession } from "../session/context";
import { Button } from "../ui/Button";
import { Checkbox, SelectField } from "../ui/fields";
import { useNotify } from "../ui/notifications";
import { scenario, type Scenario } from "./scenario";
import { simulation } from "./server";

/** Permanent notice that the data is simulated. Short, because it is always on the screen. */
export function PrototypeNotice({ children }: { children?: ReactNode }) {
  return (
    <aside className="prototype" aria-label="Prototype">
      {children ?? (
        <p>
          <NoticeText />
        </p>
      )}
    </aside>
  );
}

/** The same in a few words, for where a dialog covers the notice. */
export function PrototypeLine() {
  return <p className="status prototype-brief">Simulated data: no server is changed.</p>;
}

function NoticeText() {
  return (
    <>
      <strong>Prototype with simulated data.</strong> Nothing here is real, and reloading the page
      starts again.
    </>
  );
}

/** The notice with controls that bring up the states a real server shows only now and then. */
export function PrototypeBar() {
  const [open, setOpen] = useState(false);
  const current = useSyncExternalStore((listener) => scenario.subscribe(listener), scenario.get);
  const { refresh } = useSession();
  const notify = useNotify();
  return (
    <PrototypeNotice>
      <div className="prototype-line">
        <p>
          <NoticeText />
        </p>
        <Button
          small
          aria-expanded={open}
          aria-controls="prototype-controls"
          onPress={() => {
            setOpen(!open);
          }}
        >
          Prototype controls
        </Button>
      </div>
      <div
        id="prototype-controls"
        className="prototype-controls"
        hidden={!open}
        data-opened={open || undefined}
      >
        <SelectField
          label="Answers of the API"
          value={current.responses}
          options={[
            { value: "normal", label: "Normal" },
            { value: "slow", label: "Slow (4 seconds)" },
            { value: "failing", label: "Failing" },
            { value: "empty", label: "Empty lists" },
          ]}
          onChange={(value) => {
            scenario.set({ responses: value as Scenario["responses"] });
            refresh();
          }}
        />
        <SelectField
          label="State of this server"
          value={current.server}
          options={[
            { value: "synchronized", label: "Synchronized" },
            { value: "delayed", label: "Delayed" },
            { value: "partial", label: "Partial" },
            { value: "isolated", label: "Isolated" },
            { value: "waiting", label: "Waiting for the first copy" },
          ]}
          onChange={(value) => {
            scenario.set({ server: value as SyncState });
            refresh();
          }}
        />
        <Checkbox
          label="Somebody else changes the records before my next save"
          checked={current.conflictNext}
          onChange={(conflictNext) => {
            scenario.set({ conflictNext });
          }}
        />
        <Checkbox
          label="The answer to my next change is lost, after the change is made"
          checked={current.loseNext}
          onChange={(loseNext) => {
            scenario.set({ loseNext });
          }}
        />
        <Checkbox
          label="The server has something to warn of"
          checked={current.warning}
          onChange={(warning) => {
            scenario.set({ warning });
            refresh();
          }}
        />
        <div className="prototype-buttons">
          <Button
            small
            onPress={() => {
              simulation.finishWaits();
              refresh();
              notify("Every DNSSEC waiting period has ended.");
            }}
          >
            End DNSSEC waiting periods
          </Button>
          <Button
            small
            onPress={() => {
              simulation.expireSession();
              refresh();
            }}
          >
            End my session
          </Button>
        </div>
      </div>
    </PrototypeNotice>
  );
}
