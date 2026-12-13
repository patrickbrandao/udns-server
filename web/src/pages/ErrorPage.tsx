import { isRouteErrorResponse, useRouteError } from "react-router";
import { useExtras } from "../layout/extras";

/**
 * Shown when a page fails to render. It is drawn outside the layout, which may be the part
 * that failed, and uses a plain link that reloads the interface.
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
      <div className="notices">{notice}</div>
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
