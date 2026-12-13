import { Link, useLocation } from "react-router";
import { Page } from "../layout/Page";
import { Data } from "../ui/Data";

/** Shown for any address that does not match a page. */
export function NotFoundPage() {
  const { pathname } = useLocation();
  return (
    <Page title="Page not found">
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
