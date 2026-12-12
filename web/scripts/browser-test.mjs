// Browser test of the web interface (task 009, specs/011).
//
// Serves the built interface with the real web.Handler (scripts/serve.go) and opens every
// page in Google Chrome, in the light and dark themes and at 1280 and 360 pixels of width.
// It fails on:
//   - any content security policy violation or console error;
//   - any accessibility violation found by axe-core, including color contrast (WCAG AA);
//   - horizontal scrolling at 360 pixels of width;
//   - keyboard navigation that does not reach the content.
//
// Needs Go, a built interface (npm run build) and Google Chrome. Set CHROME_PATH to use
// another Chrome or Chromium executable.
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { createInterface } from "node:readline";
import { chromium } from "playwright-core";

/** Pages to visit: every route of src/routes.tsx, and addresses that fall back to "page not found". */
const pages = [
  { path: "/", heading: "Overview" },
  { path: "/no/such/page", heading: "Page not found" },
  { path: "/zones/example.com", heading: "Page not found" },
];

const themes = ["light", "dark"];
const widths = [1280, 360];

const axeSource = readFileSync(
  createRequire(import.meta.url).resolve("axe-core/axe.min.js"),
  "utf8",
);

const failures = [];
const fail = (message) => {
  failures.push(message);
  console.error(`FAIL ${message}`);
};

/** Starts scripts/serve.go and returns its address and a function that stops it. */
async function startServer() {
  const child = spawn("go", ["run", "./scripts/serve.go"], { stdio: ["pipe", "pipe", "inherit"] });
  const exited = new Promise((_, reject) => {
    child.on("exit", (code) => reject(new Error(`scripts/serve.go exited with code ${code}`)));
    child.on("error", reject);
  });
  const lines = createInterface({ input: child.stdout });
  const firstLine = new Promise((resolve) => lines.once("line", resolve));
  const url = await Promise.race([firstLine, exited]);
  exited.catch(() => {});
  return {
    url,
    stop: () => {
      child.stdin.end();
    },
  };
}

/** Opens a page and records every CSP violation, console error and failed request. */
async function open(context, url, label) {
  const page = await context.newPage();
  page.on("console", (msg) => {
    if (msg.type() === "error" || msg.type() === "warning") {
      fail(`${label}: console ${msg.type()}: ${msg.text()}`);
    }
  });
  page.on("pageerror", (error) => fail(`${label}: page error: ${error.message}`));
  page.on("requestfailed", (req) => fail(`${label}: request failed: ${req.url()}`));
  page.on("response", (res) => {
    if (res.status() >= 400) fail(`${label}: ${res.status()} for ${res.url()}`);
  });
  await page.addInitScript(() => {
    window.__cspViolations = [];
    document.addEventListener("securitypolicyviolation", (e) => {
      window.__cspViolations.push(`${e.violatedDirective} blocked ${e.blockedURI || "inline"}`);
    });
  });
  await page.goto(url, { waitUntil: "networkidle" });
  return page;
}

async function cspViolations(page) {
  return page.evaluate(() => window.__cspViolations);
}

/** Runs axe-core with the WCAG 2.2 A and AA rules. */
async function runAxe(page) {
  await page.evaluate(axeSource);
  return page.evaluate(async () => {
    const result = await window.axe.run(document, {
      runOnly: {
        type: "tag",
        values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"],
      },
    });
    const contrast = (list) => list.find((r) => r.id === "color-contrast")?.nodes.length ?? 0;
    return {
      violations: result.violations.map(
        (v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`,
      ),
      contrastPasses: contrast(result.passes),
      contrastIncomplete: contrast(result.incomplete),
    };
  });
}

async function checkPage(browser, base, { path, heading }, theme, width) {
  const label = `${path} (${theme}, ${width}px)`;
  const context = await browser.newContext({
    colorScheme: theme,
    viewport: { width, height: 800 },
  });
  const page = await open(context, base + path, label);

  const h1 = await page.locator("h1").textContent();
  if (h1 !== heading) fail(`${label}: heading is "${h1}", want "${heading}"`);

  for (const v of await cspViolations(page)) fail(`${label}: CSP violation: ${v}`);

  // The style that react-aria creates must be loaded, carry the nonce and apply.
  const pressable = await page.evaluate(() => {
    const style = document.getElementById("react-aria-pressable-style");
    const el = document.querySelector("[data-react-aria-pressable]");
    return {
      style: (style?.sheet?.cssRules.length ?? 0) > 0,
      nonce:
        style?.nonce !== "" &&
        style?.nonce === document.querySelector('meta[name="csp-nonce"]')?.nonce,
      touchAction: el ? getComputedStyle(el).touchAction : null,
    };
  });
  if (pressable.touchAction !== null) {
    if (!pressable.style || !pressable.nonce)
      fail(`${label}: react-aria style missing or without the nonce`);
    // Chrome reports "pan-x pan-y pinch-zoom" by its equivalent, "manipulation".
    if (!["manipulation", "pan-x pan-y pinch-zoom"].includes(pressable.touchAction)) {
      fail(`${label}: react-aria style not applied (touch-action: ${pressable.touchAction})`);
    }
  }

  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - window.innerWidth,
  );
  if (overflow > 0) fail(`${label}: scrolls horizontally by ${overflow}px`);

  const axe = await runAxe(page);
  for (const v of axe.violations) fail(`${label}: axe ${v}`);
  if (axe.contrastIncomplete > 0)
    fail(`${label}: axe could not decide the contrast of ${axe.contrastIncomplete} elements`);
  if (axe.contrastPasses === 0) fail(`${label}: axe checked the contrast of no element`);

  console.log(
    `ok ${label}: ${axe.violations.length} axe violations, contrast AA on ${axe.contrastPasses} elements, ` +
      `react-aria style ${pressable.touchAction === null ? "not used" : "applied with nonce"}, ` +
      `horizontal overflow ${Math.max(overflow, 0)}px`,
  );
  await context.close();
}

/** Keyboard: the skip link comes first and moves focus to the content; links navigate and focus the heading. */
async function checkKeyboard(browser, base) {
  const label = "keyboard";
  const context = await browser.newContext({ viewport: { width: 360, height: 800 } });
  const page = await open(context, `${base}/no/such/page`, label);
  const active = () => page.evaluate(() => document.activeElement?.textContent?.trim() ?? "");

  await page.keyboard.press("Tab");
  if ((await active()) !== "Skip to content")
    fail(`${label}: first Tab focuses "${await active()}"`);
  await page.keyboard.press("Enter");
  const inMain = await page.evaluate(() =>
    document.getElementById("main")?.contains(document.activeElement),
  );
  if (!inMain) fail(`${label}: the skip link does not move focus to the content`);

  let reached = false;
  for (let i = 0; i < 10 && !reached; i++) {
    await page.keyboard.press("Tab");
    reached = (await active()) === "Go to the overview";
  }
  if (!reached) fail(`${label}: Tab never reaches "Go to the overview"`);
  await page.keyboard.press("Enter");
  await page.waitForURL(`${base}/`);
  await page.locator("h1", { hasText: "Overview" }).waitFor();
  await page
    .waitForFunction(() => document.activeElement?.tagName === "H1", null, { timeout: 2000 })
    .catch(() => {});
  const focused = await page.evaluate(
    () => document.activeElement?.tagName + " " + document.activeElement?.textContent,
  );
  if (focused !== "H1 Overview")
    fail(`${label}: after navigating, focus is on "${focused}", want the heading`);
  for (const v of await cspViolations(page)) fail(`${label}: CSP violation: ${v}`);
  console.log(`ok ${label}: skip link, Tab order and focus after navigation`);
  await context.close();
}

/** Negative control: a <style> without the nonce must be blocked and reported. */
async function checkPolicyEnforced(browser, base) {
  const context = await browser.newContext();
  const page = await context.newPage();
  await page.goto(`${base}/`, { waitUntil: "networkidle" });
  const blocked = await page.evaluate(
    () =>
      new Promise((resolve) => {
        document.addEventListener("securitypolicyviolation", () => resolve(true), { once: true });
        const style = document.createElement("style");
        style.textContent = "body { color: red; }";
        document.head.append(style);
        setTimeout(() => resolve(false), 2000);
      }),
  );
  if (!blocked) fail("control: a <style> without the nonce was not blocked");
  else console.log("ok control: a <style> without the nonce is blocked");
  await context.close();
}

const server = await startServer();
let browser;
try {
  browser = await chromium.launch(
    process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : { channel: "chrome" },
  );
  console.log(`Chrome ${browser.version()}, server ${server.url}`);
  for (const p of pages) {
    for (const theme of themes) {
      for (const width of widths) {
        await checkPage(browser, server.url, p, theme, width);
      }
    }
  }
  await checkKeyboard(browser, server.url);
  await checkPolicyEnforced(browser, server.url);
} catch (error) {
  fail(error instanceof Error ? error.message : String(error));
} finally {
  await browser?.close();
  server.stop();
}

if (failures.length > 0) {
  console.error(`\n${failures.length} problem(s) found.`);
  process.exit(1);
}
console.log("\nNo problems found.");
