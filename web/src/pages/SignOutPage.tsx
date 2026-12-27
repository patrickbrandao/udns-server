import { useEffect } from "react";
import { Navigate } from "react-router";
import { api } from "../api/client";
import { useResource } from "../hooks/useResource";
import { Page } from "../layout/Page";
import { useSession } from "../session/context";
import { ResourceView } from "../ui/Async";

/**
 * Ends the session. It is a page, and not just a button, so that leaving a zone with
 * pending changes asks first, as any other navigation does.
 */
export function SignOutPage() {
  const { account, setAccount } = useSession();
  const result = useResource("sign-out", async () => {
    await api.logout();
    return true;
  });
  useEffect(() => {
    if (result.data && account !== null) setAccount(null);
  }, [result.data, account, setAccount]);

  if (account === null) return <Navigate to="/login" replace />;
  return (
    <main id="main" tabIndex={-1} className="site-main site-main-narrow">
      <Page title="Signing out">
        <ResourceView what="the end of the session" resource={result}>
          {() => null}
        </ResourceView>
      </Page>
    </main>
  );
}
