# Web interface

The web interface is the main way for people to administer udns-server. It is compiled into the binary and uses only
the public API under `/api/v1`. It loads nothing from third parties: no fonts, CDNs or telemetry.

The light and dark themes follow the preference of the operating system. Times appear in the time zone of the browser,
with UTC beside them.

> **The interface is a prototype.** Every screen works, but with simulated data: nothing you see is real, nothing you
> change reaches a DNS server, and reloading the page starts again. A yellow notice says so at the top of every page. It
> goes away when the screens use the API of the server.

## Trying the prototype

The sign-in page lists the simulated accounts: `admin` (administrator), `editor` (edits some zones), `viewer` (only
reads) and `newcomer` (first access, must change the password). All use the password `prototype-only`, which opens
nothing outside the prototype.

**Prototype controls**, in the yellow notice, bring up what a real server shows only now and then: slow or failing
answers, empty lists, a delayed or isolated server, somebody else changing the same records before your next save, an
answer that is lost after the change is made, the end of the DNSSEC waiting periods and the end of your session.

## Screens

| Screen | Who sees it | What it does |
|---|---|---|
| Sign in, change password | everybody | the first access requires a new password; when a session ends, the page asks for the password again and keeps what you typed, unless you choose another account |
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

A page that your role does not open, or a zone that you cannot see, shows no data and no action: only that it was not
found. This keeps the screens clear; what protects the data is the API, which checks each request.

The state of the server appears at the top of every page when there is something to say: it does not answer, it is
isolated, its data is late, or an administrator turned on query logging or debug mode. What administrators turned on is
folded in one line when there is another notice, so that all of them fit on a small phone: **Details** opens it, also
with the keyboard.

The notices, and the bar of pending changes at the bottom, stay on the screen when the page scrolls, as long as they
leave to the page at least 40% of the height of the screen, and never less than 192 pixels (more with larger letters).
When they would leave less, as on a small phone with several notices and a change that waits, or on a page enlarged to
400%, they scroll with the page: the notices are at its top and the bar is at its end. There the bar says in one line
that the server is isolated or that its data is late. The review of the changes before they are saved, which covers the
notices on a narrow screen, always says it: the line stays on the screen while a long review scrolls, also beside
**Save**, and a screen reader says what changes in it. A notice that comes while you have something open in the others
is brought to the screen.

### When something goes wrong

An error appears in the page, beside what it is about, and what you typed stays in the form. That is also so for an
answer that is not what the interface asked for, such as the page of a proxy or a list without its items. An error text
longer than 1000 characters is cut, and of a long list of errors only the first 100 appear, with how many are left. When
the server refuses because there were too many requests, the message says when to try again, if the server told it.

A change may be made although its answer never comes: the connection falls, a proxy answers that the server did not (502
or 504) or sends the request to another address, what comes cannot be read, or the disk of the server fails just as the
change is confirmed. Then the page says that it may have been done, and not that it was or that it was not. Only an
error whose code is in the contract of the API as one that did nothing, or a browser without any connection, says that
nothing was done. What you typed stays, and you do not have to reload the page:

- **Try again.** The server refuses a change to something that is not as you read it, so what was already done is not
  done over what is there. Records that are already as you sent them leave the pending changes, and the page says that
  they were already saved. If somebody else changed them meanwhile, you see both values.
- **Read what is there now**, where the page offers it, or close the question: the page reads it again.
- A zone or an account that was created is refused as one that already exists. Of several reverse zones, the page says
  which ones were created, which one may have been and how many were not sent, and goes on from there.
- The secret of an API token or of a TSIG key created in that way is lost. The form says whether the token or the key is
  on the list, without being closed, and **Read what is there now** looks again. Create another one with another name,
  and then remove the one that is there.

If a page cannot be shown at all, the menu, the notices and the pending changes of the zone stay, and **Try again**
draws it once more.

### Names that look like others

A name may have characters that cannot be seen, or that turn around the text after them, and so look like the name of
something else. The interface writes their codes in the middle of the text, as in `ad[U+200B]min`, and keeps the
direction of each text apart from the sentence where it appears. A field says it too, while you type or after you paste.
Accents, emoji and names in Arabic, Hebrew or any other script appear as usual. Selecting a text and copying it gives
the text as it is, without the codes.

Some names that hide nothing get a code too, because they have a character that can also be used for a disguise: the
narrow space of French (`U+202F`), the sign that separates vowels in Mongolian (`U+180E`) and the vowels of Khmer that
are never drawn (`U+17B4` and `U+17B5`), for example. The code changes nothing in the name.

Where the interface can only use plain text, such as the title of the window or what a screen reader says, a name that
writes a code with ordinary letters, as `[U+200B]`, appears with `[U+005B]` in the place of its bracket. So it is not
taken for a name that has the character.

Letters that look the same in different scripts, such as the Latin and the Cyrillic "a", are not told apart.

### Leaving with something not saved

Closing a form, leaving a page, discarding pending changes or choosing another account asks first, and lists what would
be lost. It asks only when there is something typed or changed, and also when you go back in the browser. Closing the
tab or reloading the page shows the question of the browser itself. Searches, filters and the names typed to confirm a
deletion are not asked about.

### Changing records

Changes wait on the screen, marked in the list, until you press **Save changes**. All of them are saved as one batch, or
none is. If somebody changed the same records after you read them, nothing is saved and each conflict shows your value
beside the current one: keep the current value, use yours or edit it. The pending changes of a zone stay while you move
between its sections. When a save ends without an answer, see [When something goes wrong](#when-something-goes-wrong).

A name without a final dot is inside the zone, as in zone files. The form shows the full name that it means.

The contact of a zone is typed as an address, and the form shows the name that goes into the SOA record. A field that
you do not touch is saved exactly as it was, even if the form would not accept it now.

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
It opens every address of `web/src/routes.tsx` as an administrator, an editor, a reader and an editor in a zone that
they only read, in the light and dark themes, at 1280 and 360 pixels of width, and once more with nobody signed in. It
also follows the main flows, with some of their errors. It fails on:

- a content security policy violation, a console error or a request to another origin;
- an accessibility violation found by axe-core, including color contrast, or a control smaller than 24 by 24 pixels;
- horizontal scrolling;
- notices and a bar of pending changes that leave the screen when there is room for them, or that stay when there is
  not, tried on eight screens from 320 by 200 to 360 by 800 pixels, or a message in the corner over that bar;
- a review of 12 changes that does not show the state of the server when it opens, and at each press of Tab until the
  focus gets to **Save**, tried on seven screens from 360 by 400 to 1280 by 800 pixels, or a new notice that comes out
  of the screen because another one is open;
- a control that the Tab key does not reach, whose focus cannot be seen, or that something covers while it has it;
- a time without UTC beside it;
- an action that is missing for who has it, or that the API would refuse to who sees it;
- an address that, with nobody signed in, shows anything other than the sign-in page.

It does not replace trying a new screen with a screen reader. It takes a few minutes and is not part of
`npm run test:coverage`. To run only some flows, build the interface and pass part of the name:
`node scripts/browser-test.mjs dnssec`. `CPU_THROTTLE=6` makes the pages run six times slower, as on a busy machine:
nothing may fail because of it.

A new page needs two declarations: who may open it, in `web/src/routes.tsx`, without which nobody sees it; and what it
offers to each person, in `web/scripts/browser/screens.mjs`, without which the browser test fails.

In the unit tests, `paste` of `web/src/test/render.tsx` fills a field at once. Typing key by key draws the page again at
each one, which takes most of the time of a long test on a busy machine: keep it for tests about typing. `findBy` and
`waitFor` give up after 120 steps of 50 ms that the process had the time to take, and not by the clock: 6 seconds alone
on the machine, and longer when it is busy. `web/src/test/setup.ts` says why.

### Text from other people

Every text of the API that somebody else may have chosen, such as a name, a record or an error message, has the type
`Untrusted` of `web/src/untrusted.ts`, which is not a string. Putting it in the page, in an attribute or in a sentence
is an error of types, or of lint in a template or when it is added to a string. The ways out are:

| Use | For |
|---|---|
| `<Data value={name} />` | the page: isolates the direction and marks what cannot be seen |
| `plain(name)` | where only a string fits: `aria-label`, the title of the window, an option of a list |
| `raw(name)` | comparing and sending back to the API |
| `keyOf(name)` | the `key` of an element or of a request: a string of plain ASCII, different for each text |
| `addressPart(name)` | one part of an address, already escaped |
| ``joined`${name} and ${other}` `` | a longer text with names in it, which is `Untrusted` too |
| `exact(name)` | the clipboard, the value of a field and the rules of DNS, which take only a string |

`raw` gives the type `Raw`, which is neither a string nor something that React draws. A variable, another name in the
import, `.trim()`, a condition or a sum do not change that: each of them is refused by the types or by ESLint.
`JSON.stringify` and `String.raw` of a value with such a text in it give `Raw` too, `Object.values` and
`Object.entries` keep the type of what is inside, and ESLint refuses `String` written as an argument of another
function, as in `map(String)`, or given another name with `const`, and the windows of the browser, as `alert`. `exact`
gives a string, which nothing keeps off the page, so only the files listed in `web/eslint.config.js` may import it.
`web/src/forms.test.ts` has the forms that are refused and the ones that are accepted.

These rules find mistakes; they do not stop who goes around them on purpose. Nothing refuses a text that goes through:

- a type assertion, or a value of type `any` or `unknown`, also as JSON: `JSON.stringify(x as unknown)` is a string;
- `String` called in another way, as `String.call(null, name)` or `globalThis.String(name)`;
- `String` handed on in another way than by its name alone: in a condition, as `map(on ? String : String)`, with a
  type assertion, as `map(String as (value: unknown) => string)`, as a property of an object, as `{ text: String }`,
  or as the default value of a parameter, as `(text = String) => text(name)`;
- a function of the language or of a library that takes any value and gives a string, as `Array.prototype.join.call`,
  or that shows it outside the page, as `console.log`.

When the types come from `openapi.yaml`, its free texts must keep the type `Untrusted`. What comes from the address of
the page is a string for the compiler: show it with `<Data>` too.

ESLint also refuses every way of reading a text as HTML, such as `innerHTML`, `srcdoc` or `dangerouslySetInnerHTML`, and
of running it as code: `eval` and `new Function`.

### Answers of the API

The type of an answer is only a promise until somebody checks it. `web/src/api/shapes.ts` has one check for each type of
`web/src/api/types.ts`, and it is the only place that has them. Every function of `web/src/api/client.ts` names the
check of its answer. One that does not pass it, such as `null`, a list without `items` or an empty answer where a list
is expected, becomes the error `foreign_answer`. A request that is not a `GET` and changes nothing says so with
`harmless`; every other one is a change, and its error says in `uncertain` whether it may have been made. That is so for
every answer that is not a problem of the API that did nothing: no answer, a redirection, which is never followed, and
an error whose `code` is not in the contract, comes with another status than there, or is `result_unknown`. A page shows
the error of a change with `<ChangeError>`, which needs to know how to find out what became of it, and
`web/src/changes.test.tsx` tries every change of `client.ts` without an answer: a new one fails there until it is added.

The codes are in `web/src/api/problem-codes.json`, with the status of each one and what became of the request. They come
from `x-problem-codes`, in `openapi.yaml`, and a Go test fails when they are not the same. After a change to them, and
`make contract-write`, this writes the file:

```console
$ go test ./web -run TestProblemCodes -update-problem-codes
```

The compiler refuses a check that forgets a field. An instant is accepted only as RFC 3339 writes it, with its time
zone, as in `2026-12-13T10:00:00Z` or `2026-12-13T07:00:00.5-03:00`, whatever else the browser would understand. What
the interface does not know, besides the fields that it needs, is ignored.

An error that escapes while a page is drawn stays inside the frame: see `contained` in `web/src/routes.tsx`.

### Simulated data

The screens call only the functions of `web/src/api/client.ts`, one for each route of the API, with the types of
`web/src/api/types.ts`. They all go through `web/src/api/transport.ts`, which has the same form as `fetch` and today
points to `web/src/mock/`, an API in memory that follows the permissions, versions and errors of the specifications.
Only the transport and the entry point, `web/src/main.tsx`, import it, besides the tests, and ESLint refuses it anywhere
else, as it does `import.meta`, the files of the tests and any other export of the transport. The entry point hands its
notice and the list of accounts to the pages. To use the real API, the transport becomes `fetch`, the entry point stops
handing them, `web/src/mock/` is removed and the types come from `openapi.yaml`.

Every request that changes something carries the header `X-UDNS-Request: web`, which a page of another site cannot add,
as a protection against forged requests. The simulated API refuses a change without it. The name is provisional until
the contract of the real API defines it.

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
readers announce it. Dialogs keep the focus inside them, close with Escape and give the focus back to what opened them,
also when one takes the place of another, or to the heading when that is gone. The ones that show a secret once close
only with their button, and the one of a session that ended does not close with Escape. States always have words, never
only a color. On narrow screens each row of a table becomes a card.

Data, such as the text of a TXT record, is always shown as text and never as HTML.

It needs Chrome or Edge 112, Firefox 116, Safari 17 or a later version of them.

The interface stores nothing in the browser: no token, no data of a zone.
