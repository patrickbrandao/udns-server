import { use, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { Link } from "react-router";
import type { Status } from "../api/types";
import { useAccount } from "../session/context";
import { Data } from "../ui/Data";
import { Icon } from "../ui/Icon";
import { Time } from "../ui/Timestamp";
import { StatusSlotContext, useStatus } from "./status";

/** What is wrong, in a sentence, and what it means. */
function describe(status: Status): { problem: ReactNode; detail: string } | undefined {
  const { state, peers_connected, peers_total, pending } = status;
  const server = <Data value={status.server} />;
  const batches = `${String(pending)} ${pending === 1 ? "batch" : "batches"}`;
  switch (state) {
    case "isolated":
      return {
        problem: (
          <>
            {server} is isolated: it reaches none of the other {peers_total} servers.
          </>
        ),
        detail:
          "It still answers queries and accepts changes, which reach the others when the connection returns.",
      };
    case "delayed":
      return {
        problem: (
          <>
            {server} is delayed: {batches} to send or receive.
          </>
        ),
        detail: "What you see may be older than on another server.",
      };
    case "partial":
      return {
        problem: (
          <>
            {server} reaches {peers_connected} of the other {peers_total} servers.
          </>
        ),
        detail: "Changes reach the missing ones later.",
      };
    case "waiting":
      return {
        problem: <>{server} is still making its first copy.</>,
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

interface FoldedProps {
  tone: "danger" | "warning";
  icon: "warning" | "info";
  summary: ReactNode;
  children: ReactNode;
}

/** A notice with more to say than what fits on every screen. */
function Folded({ tone, icon, summary, children }: FoldedProps) {
  return (
    <details className={`status-${tone}`}>
      <summary className="status">
        <Icon name={icon} />
        <span>
          {summary} <span className="status-more">Details</span>
        </span>
      </summary>
      {children}
    </details>
  );
}

/**
 * Permanent notices about the server that answers (specs/011). They cannot be dismissed, and
 * stay on the screen at any width. What they mean is folded, to leave room for the page, and so
 * is what administrators turned on when there is anything else to say: on a small phone that
 * many notices would not fit, and the last one would be out of the screen.
 */
export function StatusBanner() {
  const { status, failure } = useStatus();
  const { administrator } = useAccount();
  const slot = use(StatusSlotContext);
  const found = status && describe(status);
  const queryLog = administrator ? (status?.query_log_until ?? null) : null;
  const debug = administrator ? (status?.debug_until ?? null) : null;
  if (slot === null) return null;

  const turnedOn = [
    queryLog !== null && (
      <>
        Every query to this server is being logged, with the address of who asks, until{" "}
        <Time value={queryLog} />. <Link to="/logs">Change query logging</Link>
      </>
    ),
    debug !== null && (
      <>
        Debug mode is on until <Time value={debug} />. <Link to="/logs">Change debug mode</Link>
      </>
    ),
  ].filter((notice) => notice !== false);
  const [only] = turnedOn;
  const alone = turnedOn.length === 1 && failure === undefined && !found;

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
        <Folded
          tone={status.state === "isolated" ? "danger" : "warning"}
          icon="warning"
          summary={found.problem}
        >
          <p className="status-detail">
            {found.detail} Since <Time value={status.since} />.{" "}
            {administrator && <Link to="/servers">See the servers</Link>}
          </p>
        </Folded>
      )}
      {alone && (
        <Line tone="warning" icon="info">
          {only}
        </Line>
      )}
      {turnedOn.length > 0 && !alone && (
        <Folded
          tone="warning"
          icon="info"
          summary={
            turnedOn.length === 2
              ? "Query logging and debug mode are on."
              : debug === null
                ? "Query logging is on."
                : "Debug mode is on."
          }
        >
          {turnedOn.map((notice, i) => (
            <p key={i} className="status-detail">
              {notice}
            </p>
          ))}
        </Folded>
      )}
    </div>,
    slot,
  );
}
