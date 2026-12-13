# Web interface

The web interface is the main way for people to administer udns-server. It is compiled into the binary and uses only
the public API under `/api/v1`. It loads nothing from third parties: no fonts, CDNs or telemetry.

The light and dark themes follow the preference of the operating system. Times appear in the time zone of the browser,
with UTC beside them.

> **The interface is a prototype.** Every screen works, but with simulated data: nothing you see is real, nothing you
> change reaches a DNS server, and reloading the page starts again. A yellow notice says so on every page. It goes away
> when the screens use the API of the server.

## Trying the prototype

The sign-in page lists the simulated accounts: `admin` (administrator), `editor` (edits some zones), `viewer` (only
reads) and `newcomer` (first access, must change the password). All use the password `prototype-only`, which opens
nothing outside the prototype.

**Prototype controls**, in the yellow notice, bring up what a real server shows only now and then: slow or failing
answers, empty lists, a delayed or isolated server, somebody else changing the same records before your next save, the
end of the DNSSEC waiting periods and the end of your session.

## Screens

| Screen | Who sees it | What it does |
|---|---|---|
| Sign in, change password | everybody | the first access requires a new password; when a session ends, the page asks for the password again without losing what you typed |
| Zones | everybody, only their zones | search, DNSSEC state, inactive records; administrators create zones |
| New reverse zone | administrators | creates the zones that cover a block such as `192.0.2.0/23`; explains the delegation of blocks smaller than /24 (RFC 2317) |
| Records | everybody; editors change them | filter by name and type, a form for each record type or text, several changes saved together |
| DNSSEC | everybody; administrators change it | state, DS to copy, guided key change and deactivation |
| History | everybody; editors restore | who changed what and by which means, comparison with now, restoration of a set, a batch or the whole zone |
| TSIG keys | editors of the zone | keys for DNS UPDATE; the secret appears once |
| Settings of a zone | administrators | query logging and deletion, which asks for the name of the zone |
| Your account | everybody | password and API tokens; a token appears once |
| Accounts | administrators | accounts, roles by zone, password reset, deactivation |
| Servers | administrators | state, delay, connection and warnings of each server; retirement |
| Logs | administrators | query logging of the server and of each zone, debug mode, audit and access logs |

### Changing records

Changes wait on the screen, marked in the list, until you press **Save changes**. All of them are saved as one batch, or
none is. If somebody changed the same records after you read them, nothing is saved and each conflict shows your value
beside the current one: keep the current value, use yours or edit it. Leaving the zone with pending changes asks first.

A name without a final dot is inside the zone, as in zone files. The form shows the full name that it means.

A record set marked **Inactive** is stored but not answered: two servers accepted incompatible records at the same name,
such as CNAME and A, and the newest one won. Deleting the winner makes the other active again, and the interface says so
before you save.

## Building the interface

The interface is a React and TypeScript application in the `web/` folder of the repository. Building it needs the
Node.js LTS release listed in `web/.nvmrc`; the server itself does not need Node.js at run time.

```console
$ cd web
$ npm ci
$ npm run build
$ cd ..
$ go build ./cmd/udns-server
```

`npm run build` writes the compiled files to `web/dist/`, and the Go build embeds them in the binary. A binary built
without `web/dist/` still works: the DNS server and the API are not affected, and the interface address shows a page
that explains how to build it.

## Development

| Command | What it does |
|---|---|
| `npm run dev` | development server with live reload; API calls go to `http://127.0.0.1:2080` |
| `npm run lint` | ESLint |
| `npm run format:check` | Prettier, without changing files (`npm run format` fixes them) |
| `npm run typecheck` | TypeScript type check |
| `npm test` | unit tests |
| `npm run test:coverage` | unit tests with coverage, failing below 70% |
| `npm run build` | type check and production build into `web/dist/` |
| `npm run test:browser` | build, then open every page in Google Chrome, served by the real Go handler |

`npm run test:browser` needs Go and Google Chrome; set `CHROME_PATH` to use another Chrome or Chromium executable.
It serves the built interface with the real Go handler, through the small program in `web/scripts/serve`, which is
checked by `make check` like the rest of the code and is not part of the `udns-server` binary.
It visits every page with each account that sees it, in the light and dark themes, at 1280 and 360 pixels of width, and
follows the main flow of each screen and at least one error. It fails on any content security policy violation, console
error, request to another origin, accessibility violation found by axe-core (including color contrast), horizontal
scrolling, control that the Tab key does not reach or whose focus cannot be seen, and action that the API would refuse
to the account. It takes a few minutes and is not part of `npm run test:coverage`. To run only some flows, build the
interface and pass part of the name: `node scripts/browser-test.mjs dnssec`.

### Simulated data

The screens call only the functions of `web/src/api/client.ts`, one for each route of the API, with the types of
`web/src/api/types.ts`. They all go through `web/src/api/transport.ts`, which has the same form as `fetch` and today
points to `web/src/mock/`, an API in memory with the permissions, versions and errors of the real one. To use the real
API, the transport becomes `fetch`, `web/src/mock/` is removed and the types come from `openapi.yaml`.

## How the server delivers it

- Every response carries a content security policy that allows scripts, styles, images, fonts and connections only
  from the same origin, and forbids framing the interface in other sites. Inline styles are allowed only with a
  random nonce that changes in every response of the page (`index.html`); the interface's components use it for the
  few `<style>` elements they create. For this reason the page itself has no `ETag`, is sent in full on each
  visit, and is marked `Cache-Control: no-store`, so that no browser or proxy keeps a copy of it.
- The server writes the nonce in place of a fixed marker in the `<meta name="csp-nonce">` element of
  `web/index.html` (and of the page shown when the interface was not built). Keep that element as written: the Go
  tests fail if the marker is missing, repeated or inside a comment, instead of letting the page go out without a
  nonce.
- Files under `/assets/` have the hash of their content in the name and are cached by the browser for one year. The
  other files are revalidated on each use.
- Text files are sent compressed with gzip when the browser accepts it. The first access transfers less than 500 KB
  compressed.
- Any address that is not a file opens the interface, which shows the page or its own "page not found". Addresses
  under `/api/` never return the interface.

## Accessibility

The interface aims at level AA of WCAG 2.2 and works from 360 pixels of width. Every page starts with a "Skip to
content" link. After moving to another page, the keyboard focus goes to the heading of the new page, so that screen
readers announce it. Dialogs keep the focus inside them, close with Escape and give the focus back to what opened them;
the ones that show a secret once close only with their button. States always have words, never only a color. On narrow
screens each row of a table becomes a card.

The interface stores nothing in the browser: no token, no data of a zone.
