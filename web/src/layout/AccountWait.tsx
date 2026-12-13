import { useSession } from "../session/context";
import { LoadError, Loading } from "../ui/Async";

/** The whole page while nobody knows yet who is signed in. */
export function AccountWait() {
  const { error, retry } = useSession();
  return (
    <main id="main" tabIndex={-1} className="site-main">
      {error === undefined ? (
        <Loading what="your account" />
      ) : (
        <LoadError what="your account" error={error} onRetry={retry} />
      )}
    </main>
  );
}
