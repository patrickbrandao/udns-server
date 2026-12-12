# Web interface

The web interface is the main way for people to administer udns-server. It is compiled into the binary and uses only
the public API under `/api/v1`. It loads nothing from third parties: no fonts, CDNs or telemetry.

The light and dark themes follow the preference of the operating system.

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
It visits every page in the light and dark themes, at 1280 and 360 pixels of width, and fails on any content
security policy violation, console error, accessibility violation found by axe-core (including color contrast),
horizontal scrolling or broken keyboard navigation. It is not part of `npm run test:coverage`.

## How the server delivers it

- Every response carries a content security policy that allows scripts, styles, images, fonts and connections only
  from the same origin, and forbids framing the interface in other sites. Inline styles are allowed only with a
  random nonce that changes in every response of the page (`index.html`); the interface's components use it for the
  few `<style>` elements they create. For this reason the page itself has no `ETag` and is sent in full on each
  visit.
- Files under `/assets/` have the hash of their content in the name and are cached by the browser for one year. The
  other files are revalidated on each use.
- Text files are sent compressed with gzip when the browser accepts it. The first access transfers less than 500 KB
  compressed.
- Any address that is not a file opens the interface, which shows the page or its own "page not found". Addresses
  under `/api/` never return the interface.

## Accessibility

The interface aims at level AA of WCAG 2.2 and works from 360 pixels of width. Every page starts with a "Skip to
content" link. After moving to another page, the keyboard focus goes to the heading of the new page, so that screen
readers announce it.
