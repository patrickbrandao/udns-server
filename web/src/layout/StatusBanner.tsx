import { use, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { Link } from "react-router";
import type { Status, Warning } from "../api/types";
import { useAccount } from "../session/context";
import { Data } from "../ui/Data";
import { Icon } from "../ui/Icon";
import { Time } from "../ui/Timestamp";
import { plain } from "../untrusted";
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
  const { state, peers_connected, peers_total, pending_batches } = status;
  const server = <Data value={status.server} />;
  const batches = `${String(pending_batches)} ${pending_batches === 1 ? "batch" : "batches"}`;
  switch (state) {
    case "isolated":
      return {
        problem:
          peers_total === 0 ? (
            <>{server} is isolated: it does not reach any other server.</>
          ) : peers_total === 1 ? (
            <>{server} is isolated: it does not reach the other server.</>
          ) : (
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

interface AdministratorNotice {
  /** What it is about. It stays the same while the notice says the same. */
  what: string;
  /** In a few words, when it is on. The ones without it are only counted. */
  brief?: string;
  text: ReactNode;
}

const ends = (until: string | null) =>
  until === null ? (
    ""
  ) : (
    <>
      {" "}
      until <Time value={until} />
    </>
  );

const warningFallbacks: Record<Warning["code"], string> = {
  clock_skew: "The clock of a server differs from the rest of the group.",
  incompatible_version: "A server is running an incompatible version.",
  duplicate_identity: "Two servers share the same identity.",
  snapshot_failed: "The latest synchronization snapshot failed.",
  writes_stopped: "The database is not accepting changes.",
  no_administrator: "There is no active administrator account.",
  certificate_not_renewed: "The HTTPS certificate could not be renewed.",
  backup_disabled: "Automatic backups are not enabled.",
  backup_failed: "The last automatic backup failed.",
  geoip_unavailable: "The GeoIP database is unavailable; country view conditions will not match.",
};

/** What administrators turned on, and what asks for one of them. */
function administratorNotices(status: Status): AdministratorNotice[] {
  const { query_log, debug, missing_secrets, warnings } = status;
  const notices: AdministratorNotice[] = [];
  if (query_log.enabled) {
    notices.push({
      what: "query-log",
      brief: "Query logging is on.",
      text: (
        <>
          Every query to this server is being logged, with the address of who asks
          {ends(query_log.until)}. <Link to="/logs">Change query logging</Link>
        </>
      ),
    });
  }
  if (debug.enabled) {
    notices.push({
      what: "debug",
      brief: "Debug mode is on.",
      text: (
        <>
          Debug mode is on{ends(debug.until)}, recording DNS and API requests with IP addresses.{" "}
          <Link to="/logs">Change debug mode</Link>
        </>
      ),
    });
  }
  if (missing_secrets > 0) {
    notices.push({
      what: "secrets",
      text: `The secret part of ${missing_secrets === 1 ? "1 item has" : `${String(missing_secrets)} items have`} not arrived from the other servers yet. What depends on it does not work here.`,
    });
  }
  for (const { code, detail } of warnings) {
    notices.push({
      what: code,
      text: plain(detail).trim() === "" ? warningFallbacks[code] : <Data sentence value={detail} />,
    });
  }
  return notices;
}

function summaryOf(notices: AdministratorNotice[]): string {
  const briefs = notices.flatMap(({ brief }) => brief ?? []);
  const others = notices.length - briefs.length;
  if (others > 0) {
    briefs.push(
      others === 1
        ? "1 warning for administrators."
        : `${String(others)} warnings for administrators.`,
    );
  }
  return briefs.join(" ");
}

/**
 * Permanent notices about the server that answers (specs/011). They cannot be dismissed, and
 * stay on the screen when it has room for them (see bars.ts). What they mean is folded, to leave
 * room for the page, and so is what is only for administrators when there is anything else to say:
 * on a small phone that many notices would not fit.
 */
export function StatusBanner() {
  const { status, failure } = useStatus();
  const { administrator } = useAccount();
  const slot = use(StatusSlotContext);
  const found = status && describe(status);
  if (slot === null) return null;

  const forAdministrators = administrator && status ? administratorNotices(status) : [];
  const what = forAdministrators.map((notice) => notice.what).join(" ");
  const [only] = forAdministrators;
  const alone = forAdministrators.length === 1 && failure === undefined && !found;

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
            {found.detail} Since <Time value={status.since} />.
            {administrator && (
              <>
                {" "}
                <Link to="/servers">See the servers</Link>
              </>
            )}
          </p>
        </Folded>
      )}
      {alone && only && (
        <Line what={what} tone="warning" icon="info">
          {only.text}
        </Line>
      )}
      {forAdministrators.length > 0 && !alone && (
        <Folded what={what} tone="warning" icon="info" summary={summaryOf(forAdministrators)}>
          {forAdministrators.map((notice, i) => (
            <p key={i} className="status-detail">
              {notice.text}
            </p>
          ))}
        </Folded>
      )}
    </div>,
    slot,
  );
}
