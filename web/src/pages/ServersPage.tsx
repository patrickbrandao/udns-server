import { useState } from "react";
import { api } from "../api/client";
import type { Server, SyncState } from "../api/types";
import { usePages } from "../hooks/usePages";
import { Page } from "../layout/Page";
import { PagesView } from "../ui/Async";
import { Badge, type Tone } from "../ui/Badge";
import { Button } from "../ui/Button";
import { Data, DataList } from "../ui/Data";
import { ConfirmDialog } from "../ui/ConfirmDialog";
import { Notice } from "../ui/Notice";
import { useNotify } from "../ui/notifications";
import { Time } from "../ui/Timestamp";
import { plain } from "../untrusted";

const states: Record<SyncState, { tone: Tone; label: string }> = {
  waiting: { tone: "info", label: "Making its first copy" },
  synchronized: { tone: "ok", label: "Synchronized" },
  delayed: { tone: "warning", label: "Delayed" },
  partial: { tone: "warning", label: "Partly connected" },
  isolated: { tone: "danger", label: "Isolated" },
};

function StateBadge({ server: { self, connected, state } }: { server: Server }) {
  if (!self && !connected) return <Badge tone="danger">Not connected</Badge>;
  if (state === null) return <Badge tone="neutral">State unknown</Badge>;
  return <Badge tone={states[state].tone}>{states[state].label}</Badge>;
}

/** Every server of the group as this one sees it: state, delay, connection and warnings. */
export function ServersPage() {
  const notify = useNotify();
  const pages = usePages("servers", (cursor, signal) => api.servers(cursor, signal));
  const [retiring, setRetiring] = useState<Server>();
  const self = pages.items?.find((s) => s.self);
  return (
    <Page
      title="Servers"
      actions={
        <Button isPending={pages.loading && pages.items !== undefined} onPress={pages.reload}>
          Read again
        </Button>
      }
    >
      {self && (
        <p>
          As seen by <Data value={self.name} />, the server you are using.
        </p>
      )}
      <PagesView what="servers" pages={pages} empty={<p>No servers.</p>}>
        {(servers) => (
          <ul className="servers">
            {servers.map((server) => (
              <li key={server.id} className="card">
                <div className="review-head">
                  <h2>
                    <Data value={server.name} />
                    {server.self && <span className="muted"> (this server)</span>}
                  </h2>
                  <StateBadge server={server} />
                </div>
                <dl className="pairs">
                  <div>
                    <dt>Addresses</dt>
                    <dd className={server.addresses.length === 0 ? undefined : "code"}>
                      {server.addresses.length === 0 ? (
                        "None"
                      ) : (
                        <DataList values={server.addresses} />
                      )}
                    </dd>
                  </div>
                  {!server.self && (
                    <>
                      <div>
                        <dt>Connection</dt>
                        <dd>
                          {server.connected ? "Connected since " : "Disconnected since "}
                          <Time value={server.since} />
                        </dd>
                      </div>
                      <div>
                        <dt>Delay</dt>
                        <dd>
                          {server.lag_ms === null ? "Unknown" : `${String(server.lag_ms)} ms`}
                        </dd>
                      </div>
                      <div>
                        <dt>Batches waiting for it</dt>
                        <dd>{server.pending_batches}</dd>
                      </div>
                      <div>
                        <dt>Last confirmation</dt>
                        <dd>
                          {server.last_confirmed_at === null ? (
                            "Never"
                          ) : (
                            <Time value={server.last_confirmed_at} />
                          )}
                        </dd>
                      </div>
                    </>
                  )}
                  <div>
                    <dt>Version</dt>
                    <dd>
                      {plain(server.software) === "" ? "Unknown" : <Data value={server.software} />}
                    </dd>
                  </div>
                  <div>
                    <dt>Identity</dt>
                    <dd className="code">
                      <Data value={server.id} />
                    </dd>
                  </div>
                </dl>
                {server.warnings.map((warning, i) => (
                  <Notice key={i} tone="warning">
                    <p>
                      <Data sentence value={warning.detail} />
                    </p>
                  </Notice>
                ))}
                {!server.self && (
                  <div className="row">
                    <Button
                      small
                      aria-label={`Retire ${plain(server.name)}`}
                      onPress={() => {
                        setRetiring(server);
                      }}
                    >
                      Retire…
                    </Button>
                  </div>
                )}
              </li>
            ))}
          </ul>
        )}
      </PagesView>
      {retiring && (
        <ConfirmDialog
          title="Retire server"
          action="Retire server"
          failure="Could not retire the server"
          typed={retiring.name}
          onClose={() => {
            setRetiring(undefined);
          }}
          onRead={pages.reload}
          onConfirm={async () => {
            await api.retireServer(retiring);
            setRetiring(undefined);
            notify(
              <>
                <Data value={retiring.name} /> is no longer part of the group.
              </>,
            );
            pages.reload();
          }}
        >
          <p>
            The other servers stop accepting{" "}
            <strong>
              <Data value={retiring.name} />
            </strong>
            , and what is kept for it is discarded. Changes made only there, and not sent yet, are
            lost.
          </p>
          <Notice tone="warning" title="It still knows the secret of the group">
            <p>
              If somebody else may have had access to it, change the secret in every server after
              this: <code>udns-server group secret</code> creates a new one.
            </p>
          </Notice>
        </ConfirmDialog>
      )}
    </Page>
  );
}
