import { use, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { Link } from "react-router";
import type { Status } from "../api/types";
import { useAccount } from "../session/context";
import { Data } from "../ui/Data";
import { Icon } from "../ui/Icon";
import { Time } from "../ui/Timestamp";
import { followReview, revealNotice } from "./bars";
import { StatusSlotContext, useStatus, type StatusValue } from "./status";

interface Description {
  /** What is wrong, in a sentence. */
  problem: ReactNode;
  /** The same in a few words. */
  brief: ReactNode;
  /** What it means. */
  detail: string;
}

function describe(status: Status): Description | undefined {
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
        brief: <>{server} is isolated.</>,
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
        brief: <>{server} is delayed.</>,
        detail: "What you see may be older than on another server.",
      };
    case "partial":
      return {
        problem: (
          <>
            {server} reaches {peers_connected} of the other {peers_total} servers.
          </>
        ),
        brief: (
          <>
            {server} reaches {peers_connected} of {peers_total} servers.
          </>
        ),
        detail: "Changes reach the missing ones later.",
      };
    case "waiting":
      return {
        problem: <>{server} is still making its first copy.</>,
        brief: <>{server} is making its first copy.</>,
        detail: "It answers no queries until it ends.",
      };
    case "synchronized":
      return undefined;
  }
}

/**
 * Brings to the screen what a notice starts to say, when it comes below what somebody opened in
 * the others. `what` is the same while it says the same.
 */
function useRevealed<T extends HTMLElement>(what: string) {
  const ref = useRef<T>(null);
  useLayoutEffect(() => {
    if (ref.current !== null) revealNotice(ref.current);
  }, [what]);
  return ref;
}

interface LineProps {
  what: string;
  tone: "danger" | "warning";
  icon: "danger" | "info";
  children: ReactNode;
}

function Line({ what, tone, icon, children }: LineProps) {
  const ref = useRevealed<HTMLParagraphElement>(what);
  return (
    <p ref={ref} className={`status status-${tone}`}>
      <Icon name={icon} />
      <span>{children}</span>
    </p>
  );
}

interface FoldedProps {
  what: string;
  tone: "danger" | "warning";
  icon: "warning" | "info";
  summary: ReactNode;
  children: ReactNode;
}

/** A notice with more to say than what fits on every screen. */
function Folded({ what, tone, icon, summary, children }: FoldedProps) {
  const ref = useRevealed<HTMLElement>(what);
  return (
    <details className={`status-${tone}`}>
      <summary ref={ref} className="status">
        <Icon name={icon} />
        <span>
          {summary} <span className="status-more">Details</span>
        </span>
      </summary>
      {children}
    </details>
  );
}

function briefOf({ status, failure }: StatusValue): ReactNode {
  if (failure === "no_answer") return "The server is not answering.";
  if (failure === "error") return "The server could not tell its state.";
  return status && describe(status)?.brief;
}

/**
 * The same in one line, beside what is about to be saved: in the bar of the pending changes, only
 * where the notices scroll with the page, and may be out of the screen. The style sheet hides it
 * there on the others.
 */
export function ServerState() {
  const current = useStatus();
  const { status, failure } = current;
  const brief = briefOf(current);
  if (brief === undefined) return null;
  const danger = failure !== undefined || status?.state === "isolated";
  return (
    <p className={`status server-state status-${danger ? "danger" : "warning"}`}>
      <Icon name={failure === undefined ? "warning" : "danger"} />
      <span>{brief}</span>
    </p>
  );
}

/**
 * The line in the review of what is about to be saved, which always has it: the dialog covers the
 * notices on a narrow screen, and everywhere a screen reader does not leave it. So it also stays on
 * the screen while the review scrolls, and what changes in it is read aloud, as in the notices:
 * also that all is well again, for who heard that it was not.
 */
export function ReviewedServerState() {
  const current = useStatus();
  const { status } = current;
  const wrong = briefOf(current) !== undefined;
  const [warned, setWarned] = useState(wrong);
  if (wrong && !warned) setWarned(true);
  return (
    <div role="status" className="review-state" ref={followReview}>
      <ServerState />
      {!wrong && warned && status && (
        <p className="status server-state status-ok">
          <Icon name="ok" />
          <span>
            <Data value={status.server} /> is synchronized.
          </span>
        </p>
      )}
    </div>
  );
}

/**
 * Permanent notices about the server that answers (specs/011). They cannot be dismissed, and
 * stay on the screen when it has room for them (see bars.ts). What they mean is folded, to leave
 * room for the page, and so is what administrators turned on when there is anything else to say:
 * on a small phone that many notices would not fit.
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
  const on = `${queryLog === null ? "" : "query log"} ${debug === null ? "" : "debug"}`;
  const alone = turnedOn.length === 1 && failure === undefined && !found;

  return createPortal(
    <div role="status" aria-label="Server state">
      {failure === "no_answer" && (
        <Line what={failure} tone="danger" icon="danger">
          The server is not answering. What is on screen may be out of date.
        </Line>
      )}
      {failure === "error" && (
        <Line what={failure} tone="danger" icon="danger">
          The server could not tell its state. It may be isolated or delayed.
        </Line>
      )}
      {status && found && (
        <Folded
          what={status.state}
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
        <Line what={on} tone="warning" icon="info">
          {only}
        </Line>
      )}
      {turnedOn.length > 0 && !alone && (
        <Folded
          what={on}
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
