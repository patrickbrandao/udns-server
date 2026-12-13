import { simulatedAccounts, simulatedPassword } from "./state";

/** The simulated accounts, shown in the sign-in page. */
export function AccountHint() {
  return (
    <section className="hint-box" aria-labelledby="simulated-accounts">
      <h2 id="simulated-accounts">Simulated accounts</h2>
      <p>
        All with the password <code>{simulatedPassword}</code>
      </p>
      <dl className="pairs">
        {simulatedAccounts.map((a) => (
          <div key={a.username}>
            <dt>
              <code>{a.username}</code>
            </dt>
            <dd>{a.description}</dd>
          </div>
        ))}
      </dl>
    </section>
  );
}
