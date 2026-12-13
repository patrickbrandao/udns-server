import { isRouteErrorResponse, useRouteError } from "react-router";
import { useExtras } from "../layout/extras";
import { Notices } from "../layout/Notices";

/**
 * Shown when the layout fails to render, or a page outside it: what fails inside is shown there
 * (PageError.tsx). It uses a plain link that reloads the interface.
 */
export function ErrorPage() {
  const error = useRouteError();
  const { notice } = useExtras();
  const detail = isRouteErrorResponse(error)
    ? `${String(error.status)} ${error.statusText}`
    : "An unexpected error stopped this page.";

  return (
    <>
      <title>Error · udns-server</title>
      <Notices>{notice}</Notices>
      <main id="main" className="site-main">
        <h1>Something went wrong</h1>
        <p>{detail}</p>
        <p>
          <a href="/">Reload the interface</a>
        </p>
      </main>
    </>
  );
}
