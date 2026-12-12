import { Link } from "react-aria-components";
import { useLocation } from "react-router";
import { Page } from "../layout/Page";

/** Shown for any address that does not match a page. */
export function NotFoundPage() {
  const { pathname } = useLocation();
  return (
    <Page title="Page not found">
      <p>
        No page matches the address <code>{pathname}</code>.
      </p>
      <p>
        <Link href="/" className="text-link">
          Go to the overview
        </Link>
      </p>
    </Page>
  );
}
