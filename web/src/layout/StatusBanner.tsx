import { use, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { Link } from "react-router";
import type { Status } from "../api/types";
import { useAccount } from "../session/context";
import { Icon } from "../ui/Icon";
import { Time } from "../ui/Timestamp";
import { StatusSlotContext, useStatus } from "./status";

/** What is wrong, in a sentence, and what it means. */
function describe(status: Status): { problem: string; detail: string } | undefined {
  const { server, state, peers_connected, peers_total, pending } = status;
  const batches = `${String(pending)} ${pending === 1 ? "batch" : "batches"}`;
  switch (state) {
    case "isolated":
      return {
        problem: `${server} is isolated: it reaches none of the other ${String(peers_total)} servers.`,
        detail:
          "It still answers queries and accepts changes, which reach the others when the connection returns.",
      };
    case "delayed":
      return {
        problem: `${server} is delayed: ${batches} to send or receive.`,
        detail: "What you see may be older than on another server.",
      };
    case "partial":
      return {
        problem: `${server} reaches ${String(peers_connected)} of the other ${String(peers_total)} servers.`,
        detail: "Changes reach the missing ones later.",
      };
    case "waiting":
      return {
        problem: `${server} is still making its first copy.`,
        detail: "It answers no queries until it ends.",
      };
    case "synchronized":
      return undefined;
  }
}

function Line({
  tone,
  icon,
  children,
}: {
  tone: "danger" | "warning";
  icon: "danger" | "info";
  children: ReactNode;
}) {
  return (
    <p className={`status status-${tone}`}>
      <Icon name={icon} />
      <span>{children}</span>
    </p>
  );
}

/**
 * Permanent notices about the server that answers (specs/011). They cannot be dismissed, and
 * stay on the screen at any width. What they mean is folded, to leave room for the page.
 */
export function StatusBanner() {
  const { status, failure } = useStatus();
  const { administrator } = useAccount();
  const slot = use(StatusSlotContext);
  const found = status && describe(status);
  const until = status?.query_log_until ?? null;
  const debug = status?.debug_until ?? null;
  if (slot === null) return null;
  return createPortal(
    <div role="status" aria-label="Server state">
      {failure === "no_answer" && (
        <Line tone="danger" icon="danger">
          The server is not answering. What is on screen may be out of date.
        </Line>
      )}
      {failure === "error" && (
        <Line tone="danger" icon="danger">
          The server could not tell its state. It may be isolated or delayed.
        </Line>
      )}
      {status && found && (
        <details className={`status-${status.state === "isolated" ? "danger" : "warning"}`}>
          <summary className="status">
            <Icon name="warning" />
            <span>
              {found.problem} <span className="status-more">Details</span>
            </span>
          </summary>
          <p className="status-detail">
            {found.detail} Since <Time value={status.since} />.{" "}
            {administrator && <Link to="/servers">See the servers</Link>}
          </p>
        </details>
      )}
      {administrator && until !== null && (
        <Line tone="warning" icon="info">
          Every query to this server is being logged, with the address of who asks, until{" "}
          <Time value={until} />. <Link to="/logs">Change query logging</Link>
        </Line>
      )}
      {administrator && debug !== null && (
        <Line tone="warning" icon="info">
          Debug mode is on until <Time value={debug} />. <Link to="/logs">Change debug mode</Link>
        </Line>
      )}
    </div>,
    slot,
  );
}
