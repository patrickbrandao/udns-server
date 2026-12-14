import type { ReactNode } from "react";
import { Link, useLocation } from "react-router";
import { Page } from "../layout/Page";
import { Data } from "../ui/Data";
import { LostNotice } from "./LostNotice";

interface NotFoundPageProps {
  /** What was typed in the page that was here until the account lost it. */
  lost?: string[];
  children?: ReactNode;
}

/** Shown for any address that does not match a page. */
export function NotFoundPage({ lost = [], children }: NotFoundPageProps) {
  const { pathname } = useLocation();
  return (
    <Page title="Page not found">
      <LostNotice what={lost} />
      {children}
      <p>
        No page matches the address{" "}
        <code>
          <Data value={pathname} />
        </code>
        .
      </p>
      <p>
        <Link to="/zones">Go to the zones</Link>
      </p>
    </Page>
  );
}
