import { Link, useLocation } from "react-router";
import { Page } from "../layout/Page";
import { Notice } from "../ui/Notice";

/**
 * In the place of a part of a page that fails to be drawn: what is around it, as the menu, the
 * state of the server and the pending changes of a zone, stays. Opening the same address draws
 * it again.
 */
export function SectionError() {
  const location = useLocation();
  return (
    <Notice tone="danger" alert title="This page could not be shown">
      <p>An unexpected error stopped it. What was already saved is not affected.</p>
      <p>
        <Link to={location} state={location.state as unknown} replace>
          Try again
        </Link>
      </p>
    </Notice>
  );
}

/** The same for a whole page, with its heading. */
export function PageError() {
  return (
    <Page title="Something went wrong">
      <SectionError />
    </Page>
  );
}
