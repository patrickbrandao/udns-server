# Accounts and access

Several people may use one installation, and each one sees only the zones that an administrator gave to them.
Accounts, permissions and tokens are the same in every server of the group. Sessions and the count of failed logins
are of each server.

## Roles

An administrator has that role in the whole server. An editor or a viewer has it in each zone, with a permission.

| Action | Administrator | Editor of the zone | Viewer of the zone |
|---|---|---|---|
| See records and history | yes | yes | yes |
| Change records and restore | yes | yes | no |
| Create TSIG keys of the zone | yes | yes | no |
| Create tokens of their own | yes | yes, up to what the account may do | yes, only to read |
| Create and delete zones | yes | no | no |
| DNSSEC and query log | yes | no | no |
| Accounts, permissions, servers, audit | yes | no | no |

A zone without a permission does not exist for who asks: the answer is the same as for a zone that is not there.

Everything is checked at each use. A permission taken away, an account deactivated or deleted, a token deleted or
expired stop counting at once, in the middle of a session too. What another server of the group does counts here as
soon as it arrives. A server that is apart from the others does not know, and goes on with what it has.

A change is checked twice: when it arrives, and in its turn to be written, when nothing else is written. A permission
that is taken away while the change waits is gone for it too: it is refused as usual, and nothing of it is written.

Accounts, permissions, TSIG keys, tokens and passwords change only from a session, or from the command line. A token
[only reads them](#tokens).

The last active administrator cannot be deleted, deactivated or made something else. Only who has a password that this
server can check counts as another one.

## User names

Up to 64 letters, digits and the characters `. _ - @ +`, beginning with a letter or a digit. Letters of any script are
accepted, and characters that cannot be seen are not. Upper and lower case are the same: names are kept in lower case.
A name never changes.

A letter with an accent is the same letter whether the keyboard sends one character or two, in names and in passwords:
both are put in the form NFC of Unicode 17 before they are counted, kept or compared. The data of Unicode has its
license in `internal/auth/rules/nfc.LICENSE.txt`.

`admin.username` and `admin.password` follow the same rules, which `udns-server config check` applies.

## Passwords

- From 12 to 128 characters, any of them.
- Without the user name, in any case.
- Not one of the common passwords that the server carries: the 7,184 with 12 characters or more among the 500,000 most
  common of the list of ten million published by Mark Burnett, as it is in
  [SecLists](https://github.com/danielmiessler/SecLists) (MIT license, in
  `internal/auth/rules/common_passwords.LICENSE.txt`).
- A password given by an administrator, or by the command line, is temporary: until it is changed, the session is good
  for nothing else. The new one has to be different.
- Changing the password ends all the other sessions of the account, and an administrator who resets it ends all of
  them. The tokens stay. To stop everything at once, deactivate the account: its tokens count again if it is
  activated.
- Changing the own password always takes the current one, also for an administrator. This only keeps who finds a session
  open from changing it there: an open session of an administrator is enough to create another administrator, and that one
  resets any password. Sign out before leaving the browser.

There is no second factor: who has the password of an account has its zones, and with the one of an administrator, all
of them. Use a password manager and a different password for each site.

### When the password of an administrator is lost

In the machine of any server of the group, as the user of the server:

```sh
udns-server admin reset-password alice
```

It shows a temporary password and ends the sessions of the account, with the server running or stopped. See
[Command line](cli.md#admin-reset-password).

## Failed logins

| Failures | Of | Wait |
|---|---|---|
| 5 in 15 minutes | the same account and the same address | 15 minutes after the last one |
| 50 in 1 hour | the same address, whatever the accounts | 1 hour after the last one |

- An IPv6 address counts as its /56 network, which is what one client usually gets.
- A wrong current password, when changing the password, counts as a failed login.
- A success does not erase the failures before it.
- The answer is the same, and takes the same time, for an account that does not exist, a wrong password and an account
  that is not active. During the wait, nothing is checked, not even a right password.
- The counts are in the memory of the process, and go away with it.

Behind a reverse proxy that is not in `http.trusted_proxies`, all the clients have the address of the proxy: 50
failures of anybody keep everybody out for an hour. Set it.

## Cost of a password

Passwords are kept as Argon2id with 19 MiB, 2 passes and 1 thread, one of the options that the [OWASP Password Storage
Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) gives as equivalent.
The ones of RFC 9106 take 64 MiB or 2 GiB, which do not fit in the 256 MB of the container. Each hash carries its
costs, so that a later version may raise them without resetting any password.

A login cannot take the server down, nor the answers of DNS with it:

- one password is checked at a time, in a queue of 32, of which 8 of the same address and 8 of the same account, also
  with the right password. Beyond that, the server refuses at once, without checking anything, and asks to try again;
- after each one, the queue stops for as long as it took. Half of one processor is always left.

Measured in a container with 1 processor and 256 MB, on an Apple M2. The second time is with other work on the machine:

| | |
|---|---|
| One password | 25 to 95 ms |
| 100 logins at the same time, of many accounts | 32 checked in 1.7 to 4.4 s, 68 refused at once |
| Memory of 100 logins, over what the process had | 40 MiB; the limit is 64 MiB, and a test checks it |
| Sources and accounts that failed, at the most (32,768 of each) | 12 MiB |
| Each check of a permission | 0.1 to 0.3 µs; with a token, 0.3 to 0.6 µs |
| Reading 2,000 accounts, 2,000 permissions and 2,000 tokens again after a change | 25 to 85 ms |

The pause matters. With another load that took 40% of the processor, in pieces of 1 ms, 99% of them ended in:

| Passwords being checked | 99% of the pieces |
|---|---|
| none | 3 to 5 ms |
| all the time, without the pause | 41 ms |
| all the time, with the pause | 2 ms |

The 40 MiB are of a process that has little else in memory. Go lets the memory grow to twice what is in use before it
cleans: with 80 MB in use, the 100 logins took the container to 241 MiB of the 256, and to 183 MiB with
`GOMEMLIMIT=160MiB`, in the same time. So the server sets this limit by itself, to five eighths of the memory that the
container, or the systemd unit, may use: 160 MiB of 256. `GOMEMLIMIT` in the environment comes first. The record
`started` of the log has the value, in `memory_limit_bytes`. The signatures of DNSSEC [are counted](dns.md#when-the-memory-is-not-enough)
against it.

Who has no account needs some 1,500 networks to keep the queue full, and the logins of the others out: 50 failures an
hour each, at 20 passwords a second. A right password is no failure, so who has an account needs no such number, and that
is what the limit of each account is for: one account, from any number of networks, leaves 24 of the 32 places to the
others. Four accounts together can still fill the queue, from four networks: deactivate them. The sessions and the tokens
in use go on, and so does DNS. Keep the HTTP port closed to who does not need it.

## Sessions

A session ends after 30 minutes without use (`auth.session_idle`) and 24 hours after the login (`auth.session_max`).
What a page asks for by itself is no use. It is good only in the server where it began, and ends when that server
restarts. An account has at most 100 in each server: one more ends the one that was used the longest time ago.

The last login of an account, and the last use of a token, are also of each server, and only since it started.

## Tokens

A token belongs to an account, and does what the account may do or less:

- a role: in each zone, the lower of the one of the token and the one of the account counts;
- the zones, or all the ones of the account, also the ones that it gets later;
- optionally, only TXT records whose first label is `_acme-challenge`, also below one name alone. Such a token reads and
  changes only these records: the list of a zone has the ones that it reaches, and no other. Of its zones it also sees what
  is about the whole zone, such as the number of sets, the serial and the state of DNSSEC;
- optionally (mutually exclusive with `_acme-challenge`), granular `rules` (F11) restricting record reads and edits to
  matching `(pattern, types)` entries on the default view only;
- optionally, an expiration.

The value appears once, when the token is created: `udns_`, 16 digits that identify the token, `_` and 64 random
digits. The servers keep only its SHA-256. If a token leaks, the first digits say which one to delete.

A token does not change who has access, whatever its role: it cannot create, list or delete tokens, create, change or
delete accounts, permissions and TSIG keys, nor change a password. One that leaked would leave behind what goes on after
it was deleted. A token of an administrator for all the zones reads the accounts and does the rest that the account does:
prefer a lower role and a list of zones.

An account has at most 100 tokens, each with its own name.

A token with a restriction that this version of the program does not know, made in a newer server, is refused here.

## First administrator

On a server with `sync.new_group`, `admin.username` and `admin.password` create the first administrator when there is
no active one. The password is temporary. Remove both keys after the first access: while they are there, with an active
administrator in the group, each start of the server says so in the log, as a warning, also without `sync.new_group`.

An account that already has that name is not changed.

While there is no active administrator, the server says so in the log when it starts, and in `GET /status`.

## A group without administrators

Servers that are apart from each other cannot know what the others do: each one may take a different administrator
away, and both follow the rule of the last one. When they connect again, both changes count, in all of them, and
nobody is left to administer the group. DNS, the editors and the viewers go on.

The way out, in one server:

1. Set `sync.new_group: true`, and `admin.username` and `admin.password` with a name that **no account has**. In a
   server that has data, `sync.new_group` does nothing else.
2. Restart it. The account is created, and goes to the other servers.
3. Sign in, give the role back to who had it, and remove the three keys.

To avoid it, make changes of administrators with all the servers connected.

In the same way, two changes of one account made in servers that are apart do not mix: the newest one stays whole. A
new password may so be lost to a change of e-mail made elsewhere at the same time, and the old one counts again: look
at the history after a separation.
