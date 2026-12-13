// Browser test of the web interface (specs/011).
//
// Serves the built interface with the real web.Handler (scripts/serve) and, in Google
// Chrome, with a disposable profile:
//   - opens every page with each account that sees it, in the light and dark themes and at
//     1280 and 360 pixels of width, and goes through it with the Tab key;
//   - follows the main flow of each screen and at least one error (browser/flows.mjs);
//   - edits and saves records using only the keyboard.
// It fails on:
//   - any content security policy violation, console error or request to another origin;
//   - any accessibility violation found by axe-core, including color contrast (WCAG AA);
//   - horizontal scrolling;
//   - a control that Tab does not reach, that does not show its focus or that is covered;
//   - an action on the screen that the API would refuse to the account;
//   - a page without the notice that the data is simulated.
//
// Needs Go, a built interface (npm run build) and Google Chrome. Set CHROME_PATH to use
// another Chrome or Chromium executable. An argument runs only the flows with that text in
// the name: node scripts/browser-test.mjs dnssec
import { chromium } from "playwright-core";
import { flows, runFlow } from "./browser/flows.mjs";
import {
  checkTabOrder,
  fail,
  failureCount,
  goTo,
  inspect,
  open,
  openAs,
  password,
  startServer,
} from "./browser/harness.mjs";
import { screens } from "./browser/screens.mjs";

const themes = ["light", "dark"];
const widths = [1280, 360];

/** Opens every page of one account, one after the other, in the same session. */
async function checkScreens(browser, base, account, theme, width) {
  const context = await browser.newContext({
    colorScheme: theme,
    viewport: { width, height: 800 },
  });
  const page = await openAs(context, base, account, "/zones", `${account} (${theme}, ${width}px)`);
  for (const { path, heading, absent = [] } of screens[account]) {
    const label = `${path} as ${account} (${theme}, ${width}px)`;
    await goTo(page, path);
    const h1 = await page.locator("h1").innerText();
    if (h1.replace(/\s+/g, " ") !== heading)
      fail(`${label}: heading is "${h1}", want "${heading}"`);
    const contrast = await inspect(page, label);
    for (const name of absent) {
      for (const role of ["button", "link", "checkbox"]) {
        for (const found of await page.getByRole(role, { name }).all()) {
          fail(`${label}: shows "${await found.innerText()}", which the API would refuse`);
        }
      }
    }
    // The order of focus does not depend on the theme.
    const controls = theme === "light" ? await checkTabOrder(page, label) : null;
    console.log(
      `ok ${label}: contrast AA on ${contrast} elements` +
        (controls === null ? "" : `, ${controls} controls reached with Tab`),
    );
  }
  await context.close();
}

/** The sign-in page, which has no session to keep. */
async function checkSignIn(browser, base, theme, width) {
  const label = `/login (${theme}, ${width}px)`;
  const context = await browser.newContext({
    colorScheme: theme,
    viewport: { width, height: 800 },
  });
  const page = await open(context, `${base}/login`, label);
  await page.getByRole("heading", { level: 1, name: "Sign in" }).waitFor();
  await inspect(page, label);
  await checkTabOrder(page, label);
  console.log(`ok ${label}`);
  await context.close();
}

/** Signs in, opens a zone, edits a record, saves it and leaves without touching the mouse. */
async function checkKeyboard(browser, base, width) {
  const label = `keyboard (${width}px)`;
  const context = await browser.newContext({ viewport: { width, height: 800 } });
  const page = await open(context, `${base}/`, label);
  const focused = () =>
    page.evaluate(() => {
      const el = document.activeElement;
      return (el?.getAttribute("aria-label") ?? el?.innerText ?? "").replace(/\s+/g, " ").trim();
    });
  const expectFocus = async (want, when) => {
    const found = await page
      .waitForFunction(
        (text) => {
          const el = document.activeElement;
          const name = el?.getAttribute("aria-label") ?? el?.innerText ?? "";
          return name.replace(/\s+/g, " ").trim() === text;
        },
        want,
        { timeout: 10_000 },
      )
      .catch(() => null);
    if (found === null) fail(`${label}: ${when}, focus is on "${await focused()}", want "${want}"`);
  };
  const tabTo = async (want) => {
    for (let i = 0; i < 250; i++) {
      await page.keyboard.press("Tab");
      if ((await focused()) === want) return;
    }
    throw new Error(`${label}: Tab never reaches "${want}"`);
  };

  // The sign-in page gives focus to the first field.
  await page.waitForFunction(() => document.activeElement?.getAttribute("name") === "username");
  await page.keyboard.type("editor");
  await page.keyboard.press("Tab");
  await page.keyboard.type(password);
  await page.keyboard.press("Enter");
  await expectFocus("Zones", "after the sign-in");

  await page.keyboard.press("Shift+Tab");
  await page.evaluate(() => document.activeElement?.blur());
  await page.locator(".skip-link").focus();
  await page.keyboard.press("Enter");
  const inMain = await page.evaluate(() =>
    document.getElementById("main")?.contains(document.activeElement),
  );
  if (!inMain) fail(`${label}: the skip link does not move focus to the content`);

  await tabTo("example.net");
  await page.keyboard.press("Enter");
  await expectFocus("example.net Records", "after opening the zone");

  await tabTo("Edit www AAAA");
  await page.keyboard.press("Enter");
  const dialog = page.getByRole("dialog", { name: "Edit www AAAA" });
  await dialog.waitFor();
  await page.keyboard.press("Escape");
  await dialog.waitFor({ state: "detached" });
  await expectFocus("Edit www AAAA", "after Escape in the dialog");
  await page.keyboard.press("Enter");
  await dialog.waitFor();
  const inField = await page.evaluate(() => document.activeElement?.tagName);
  if (inField !== "INPUT") fail(`${label}: the dialog does not give focus to its first field`);
  await page.keyboard.press("ControlOrMeta+a");
  await page.keyboard.type("600");
  await page.keyboard.press("Enter");
  await dialog.waitFor({ state: "detached" });
  await expectFocus("Edit www AAAA", "after adding the change");
  await tabTo("Save changes");
  await page.keyboard.press("Enter");
  await page.getByText("1 change saved.").waitFor();
  await page.getByRole("region", { name: "Pending changes" }).waitFor({ state: "detached" });
  console.log(`ok ${label}: sign-in, zone, edit, Escape and save`);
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

/** Runs the tasks, a few at a time. One that fails does not stop the others. */
async function runAll(tasks, limit = 4) {
  const worker = async () => {
    for (let task = tasks.shift(); task !== undefined; task = tasks.shift()) {
      try {
        await task();
      } catch (error) {
        fail(error instanceof Error ? error.message : String(error));
      }
    }
  };
  await Promise.all(Array.from({ length: limit }, worker));
}

const only = process.argv[2]?.toLowerCase();
const server = await startServer();
let browser;
try {
  browser = await chromium.launch(
    process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : { channel: "chrome" },
  );
  console.log(`Chrome ${browser.version()}, server ${server.url}`);
  const tasks = [];
  if (only === undefined) {
    for (const theme of themes) {
      for (const width of widths) {
        tasks.push(() => checkSignIn(browser, server.url, theme, width));
        for (const account of Object.keys(screens)) {
          tasks.push(() => checkScreens(browser, server.url, account, theme, width));
        }
      }
    }
    for (const width of widths) tasks.push(() => checkKeyboard(browser, server.url, width));
    tasks.push(() => checkPolicyEnforced(browser, server.url));
  }
  for (const name of Object.keys(flows)) {
    if (only !== undefined && !name.toLowerCase().includes(only)) continue;
    // One after the other: the clipboard is the same for every page.
    tasks.push(async () => {
      await runFlow(browser, server.url, name, "light", 1280);
      await runFlow(browser, server.url, name, "dark", 360);
    });
  }
  if (tasks.length === 0) fail(`no flow has "${only}" in its name`);
  await runAll(tasks);
} catch (error) {
  fail(error instanceof Error ? error.message : String(error));
} finally {
  await browser?.close();
  server.stop();
}

if (failureCount() > 0) {
  console.error(`\n${failureCount()} problem(s) found.`);
  process.exit(1);
}
console.log("\nNo problems found.");
