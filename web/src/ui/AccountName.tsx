import { exact, type Untrusted } from "../untrusted";

/** A field that nobody sees: it tells password managers which account a password is of. */
export function AccountName({ username }: { username: Untrusted }) {
  return (
    <input
      type="text"
      name="username"
      autoComplete="username"
      value={exact(username)}
      readOnly
      hidden
    />
  );
}
