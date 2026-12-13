import { Link } from "react-router";
import type { Status } from "../api/types";
import { useAccount } from "../session/context";
import { Icon } from "../ui/Icon";
import { Time } from "../ui/Timestamp";
import { useStatus } from "./status";

function describe(status: Status): string | undefined {
  const { server, state, peers_connected, peers_total, pending } = status;
  const batches = `${String(pending)} ${pending === 1 ? "batch" : "batches"}`;
  switch (state) {
    case "isolated":
      return `${server} is isolated: it reaches none of the other ${String(peers_total)} servers. It still answers queries and accepts changes, which reach the others when the connection returns.`;
    case "delayed":
      return `${server} is delayed: ${batches} to send or receive. What you see may be older than on another server.`;
    case "partial":
      return `${server} reaches ${String(peers_connected)} of the other ${String(peers_total)} servers. Changes reach the missing ones later.`;
    case "waiting":
      return `${server} is still making its first copy. It answers no queries until it ends.`;
    case "synchronized":
      return undefined;
  }
}

/** Permanent notices about the server that answers: it cannot be dismissed (specs/011). */
export function StatusBanner() {
  const { status, unreachable } = useStatus();
  const { administrator } = useAccount();
  const problem = status && describe(status);
  const until = status?.query_log_until ?? null;
  const debug = status?.debug_until ?? null;
  return (
    <div className="status-area" role="status" aria-label="Server state">
      {unreachable && (
        <p className="status status-danger">
          <Icon name="danger" />
          <span>The server is not answering. What is on screen may be out of date.</span>
        </p>
      )}
      {status && problem !== undefined && (
        <p className={`status status-${status.state === "isolated" ? "danger" : "warning"}`}>
          <Icon name="warning" />
          <span>
            {problem} Since <Time value={status.since} />.{" "}
            {administrator && <Link to="/servers">See the servers</Link>}
          </span>
        </p>
      )}
      {administrator && until !== null && (
        <p className="status status-warning">
          <Icon name="info" />
          <span>
            Every query to this server is being logged, with the address of who asks, until{" "}
            <Time value={until} />. <Link to="/logs">Change query logging</Link>
          </span>
        </p>
      )}
      {administrator && debug !== null && (
        <p className="status status-warning">
          <Icon name="info" />
          <span>
            Debug mode is on until <Time value={debug} />. <Link to="/logs">Change debug mode</Link>
          </span>
        </p>
      )}
    </div>
  );
}
