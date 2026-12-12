import { isRouteErrorResponse, useRouteError } from "react-router";

/**
 * Shown when a page fails to render. It is drawn outside the layout, which may be the part
 * that failed, and uses a plain link that reloads the interface.
 */
export function ErrorPage() {
  const error = useRouteError();
  const detail = isRouteErrorResponse(error)
    ? `${String(error.status)} ${error.statusText}`
    : "An unexpected error stopped this page.";

  return (
    <main id="main" className="site-main">
      <title>Error · udns-server</title>
      <h1>Something went wrong</h1>
      <p>{detail}</p>
      <p>
        <a href="/" className="text-link">
          Reload the interface
        </a>
      </p>
    </main>
  );
}
