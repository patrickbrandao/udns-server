// Tools of the browser test: server, pages with a signed-in account and the checks that
// every screen must pass.
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { createInterface } from "node:readline";

const axeSource = readFileSync(
  createRequire(import.meta.url).resolve("axe-core/axe.min.js"),
  "utf8",
);

/**
 * How long to wait for what has to happen, in milliseconds. Only a failure waits that long, so it
 * does not depend on how fast the machine is: with every processor in use, the first page alone
 * may take more than ten seconds.
 */
export const patience = 90_000;

/** Password of the simulated accounts (src/mock/state.ts). */
export const password = "prototype-only";

const failures = [];
export const failureCount = () => failures.length;
export function fail(message) {
  failures.push(message);
  console.error(`FAIL ${message}`);
}

/** Starts scripts/serve and returns its address and a function that stops it. */
export async function startServer(args) {
  const child = spawn("go", ["run", "./scripts/serve", ...args], {
    stdio: ["pipe", "pipe", "inherit"],
  });
  const exited = new Promise((_, reject) => {
    child.on("exit", (code) => reject(new Error(`scripts/serve exited with code ${code}`)));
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

/**
 * A disposable context. The time zone is not UTC, and is in another day for part of it, so
 * that a time without its UTC is noticed.
 */
export function newContext(browser, theme, width, options = {}) {
  return browser.newContext({
    colorScheme: theme,
    viewport: { width, height: 800 },
    timezoneId: "America/Sao_Paulo",
    ...options,
  });
}

/** Errors that a page is expected to report, when the test provokes them. */
const expected = new WeakMap();
export const expectErrors = (page, pattern) => expected.set(page, pattern);

/**
 * Opens a page and records every CSP violation, console error and failed request, besides the
 * answers that `provoked` knows.
 */
export async function open(context, url, label, provoked) {
  const page = await context.newPage();
  page.setDefaultTimeout(patience);
  if (process.env.CPU_THROTTLE !== undefined) {
    const session = await context.newCDPSession(page);
    await session.send("Emulation.setCPUThrottlingRate", {
      rate: Number(process.env.CPU_THROTTLE),
    });
  }
  page.on("console", (msg) => {
    if (expected.get(page)?.test(msg.text())) return;
    // Chrome writes one for each answer that is an error, which is looked at below.
    if (provoked !== undefined && msg.text().startsWith("Failed to load resource:")) return;
    if (msg.type() === "error" || msg.type() === "warning") {
      fail(`${label}: console ${msg.type()}: ${msg.text()}`);
    }
  });
  page.on("pageerror", (error) => {
    if (!expected.get(page)?.test(error.message)) fail(`${label}: page error: ${error.message}`);
  });
  page.on("requestfailed", (req) => {
    // The page gives up a reading whose answer would be old.
    if (req.method() === "GET" && req.failure()?.errorText === "net::ERR_ABORTED") return;
    if (provoked?.({ status: () => 0, url: () => req.url(), request: () => req })) return;
    fail(`${label}: request failed: ${req.url()}`);
  });
  page.on("request", (req) => {
    if (new URL(req.url()).origin !== new URL(url).origin) {
      fail(`${label}: request to another origin: ${req.url()}`);
    }
  });
  page.on("response", (res) => {
    if (res.status() >= 400 && !provoked?.(res)) fail(`${label}: ${res.status()} for ${res.url()}`);
  });
  await page.addInitScript(() => {
    window.__cspViolations = [];
    document.addEventListener("securitypolicyviolation", (e) => {
      window.__cspViolations.push(`${e.violatedDirective} blocked ${e.blockedURI || "inline"}`);
    });
  });
  await page.goto(url);
  // Drawn only when the interface knows who is signed in.
  await page.locator("h1").waitFor();
  return page;
}

/** Waits until nothing on the page is being loaded, whatever the number of its parts. */
export async function settle(page) {
  await page.locator(".loading").first().waitFor({ state: "detached" });
}

/** Opens an address with an account signed in, through the sign-in page. */
export async function openAs(context, base, username, path, label) {
  const page = await open(context, base + path, label);
  await page.getByLabel("User name").fill(username);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.locator("h1", { hasText: "Sign in" }).waitFor({ state: "detached" });
  await settle(page);
  return page;
}

/**
 * Goes to another address without loading the page again, which would end the session, and
 * waits for the heading of the new page.
 */
export async function goTo(page, path, heading) {
  await page.evaluate((to) => {
    // The state that the router of the interface keeps in each entry of the history.
    const idx = (history.state?.idx ?? 0) + 1;
    history.pushState({ usr: null, key: `test${idx}`, idx }, "", to);
    dispatchEvent(new PopStateEvent("popstate"));
  }, path);
  await page.getByRole("heading", { level: 1, name: heading, exact: true }).waitFor();
  await settle(page);
}

/** Runs axe-core with the WCAG 2.2 A and AA rules. */
async function runAxe(page) {
  if (!(await page.evaluate(() => "axe" in window))) await page.evaluate(axeSource);
  return page.evaluate(async () => {
    const result = await window.axe.run(document, {
      runOnly: {
        type: "tag",
        values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"],
      },
    });
    const contrast = (list) => list.find((r) => r.id === "color-contrast")?.nodes ?? [];
    return {
      violations: result.violations.map(
        (v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`,
      ),
      contrastPasses: contrast(result.passes).length,
      contrastIncomplete: contrast(result.incomplete).map(
        (n) => `${n.target.join(" ")} (${n.any[0]?.message ?? ""})`,
      ),
    };
  });
}

/** What the page keeps of a screen of this height, at least, for the bars to stay: see styles.css. */
const pageRoom = (height) => Math.max(192, 0.4 * height);

/** What is wrong with the bars on a screen with room for them: they are on it, wherever the page is. */
async function checkFixedBars(page) {
  const found = await page.evaluate(() => {
    const before = scrollY;
    const bar = document.querySelector(".notices");
    const open = bar.querySelector("details[open], [data-opened]") !== null;
    const hidden = new Set();
    for (const y of [document.documentElement.scrollHeight, 0]) {
      scrollTo(0, y);
      for (const element of document.querySelectorAll(
        ".prototype strong, .notices .status, .pending button",
      )) {
        // What is opened may be longer than their part of the screen, which scrolls by itself.
        if (open && bar.contains(element))
          bar.scrollTop += element.getBoundingClientRect().top - bar.getBoundingClientRect().top;
        const box = element.getBoundingClientRect();
        const at = document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2);
        if (at === null || !(element.contains(at) || at.contains(element)))
          hidden.add(element.textContent);
      }
    }
    scrollTo(0, before);
    bar.scrollTop = 0;
    const height = (selector) =>
      document.querySelector(selector)?.getBoundingClientRect().height ?? 0;
    return {
      hidden: [...hidden],
      open,
      notices: height(".notices"),
      pending: height(".pending"),
      repeated: document.querySelector(".server-state")?.checkVisibility() ?? false,
    };
  });
  const { height } = page.viewportSize();
  const problems = found.hidden.map((name) => `"${name}" leaves the screen`);
  // More on the smallest phones, and when somebody opens the details, which fold again.
  const limit = found.open ? 0.6 : height < 600 ? 0.45 : 0.35;
  if (found.notices / height > limit)
    problems.push(`the notices take ${Math.round((found.notices / height) * 100)}% of the screen`);
  const free = height - found.notices - found.pending;
  if (free < pageRoom(height) - 1) problems.push(`the bars leave only ${Math.round(free)}px`);
  if (found.repeated) problems.push("the state of the server is twice on the screen");
  return problems;
}

/**
 * The same on a screen without room for them, as the one of a page enlarged to 400%: the notices
 * and the pending changes scroll with the page, are all there, and leave the whole screen to it.
 */
async function checkScrollingBars(page) {
  const found = await page.evaluate(() => {
    const problems = [];
    const before = scrollY;
    const name = (element) => element.textContent.trim().slice(0, 40);
    const part = (element) => {
      const { top, bottom } = element.getBoundingClientRect();
      return Math.max(0, Math.min(bottom, innerHeight) - Math.max(top, 0)) / innerHeight;
    };
    for (const element of document.querySelectorAll(
      ".prototype strong, .notices .status, .pending .status, .pending button",
    )) {
      element.scrollIntoView({ block: "center" });
      const box = element.getBoundingClientRect();
      const at = document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2);
      if (at === null || !(element.contains(at) || at.contains(element)))
        problems.push(`"${name(element)}" cannot be brought to the screen`);
    }
    // The middle of the page, where none of them belongs.
    const main = document.getElementById("main").getBoundingClientRect();
    if (main.height > 4 * innerHeight) {
      scrollTo(0, scrollY + main.top + main.height / 2);
      for (const element of document.querySelectorAll(".notices, .pending")) {
        if (part(element) > 0)
          problems.push(
            `"${name(element)}" takes ${Math.round(part(element) * 100)}% of the screen`,
          );
      }
    }
    scrollTo(0, before);
    const height = (selector) =>
      document.querySelector(selector)?.getBoundingClientRect().height ?? 0;
    return {
      problems,
      open: document.querySelector(".notices details[open], [data-opened]") !== null,
      bars: height(".notices") + height(".pending-bar"),
    };
  });
  const { height } = page.viewportSize();
  const free = height - found.bars;
  if (!found.open && free > pageRoom(height) + 1)
    found.problems.push(`the bars scroll, although they would leave ${Math.round(free)}px`);
  return found.problems;
}

/** Waits until what depends on the size of the window, or of a part of the page, was drawn again. */
export function drawn(page) {
  return page.evaluate(
    () => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))),
  );
}

/** Whether the bars stay on the screen, undefined behind a dialog, where everything is dimmed. */
export function barsStay(page) {
  return page.evaluate(() =>
    document.querySelector(".overlay") === null
      ? getComputedStyle(document.querySelector(".notices")).position === "sticky"
      : undefined,
  );
}

/** The notices and the pending changes are where they can be read, and leave room to the page. */
export async function checkBars(page, label) {
  await drawn(page);
  const stay = await barsStay(page);
  if (stay === undefined) return;
  const problems = await (stay ? checkFixedBars(page) : checkScrollingBars(page));
  for (const problem of problems) fail(`${label}: ${problem}`);
}

/** Every time is in the zone of the browser, with UTC beside it (specs/011). */
async function checkTimes(page, label) {
  const wrong = await page.evaluate(() =>
    [...document.querySelectorAll("time")].flatMap((element) => {
      const date = new Date(element.dateTime);
      // The Swedish form is the one of the interface: 2026-12-13 10:32:05.
      const local = date.toLocaleString("sv-SE");
      const utc = date.toLocaleString("sv-SE", { timeZone: "UTC" });
      const sameDay = local.slice(0, 10) === utc.slice(0, 10);
      const want = `${local} (${sameDay ? utc.slice(11) : utc} UTC)`;
      return element.textContent === want ? [] : [`"${element.textContent}", want "${want}"`];
    }),
  );
  for (const problem of wrong) fail(`${label}: time ${problem}`);
}

/** Controls are at least 24 by 24 pixels, the smallest target of WCAG 2.2. */
async function checkTargets(page, label) {
  const small = await page.evaluate(() =>
    [...document.querySelectorAll("button, input, select, textarea, summary, .nav-link, .tab")]
      .filter((element) => element.checkVisibility())
      .map((element) => ({ element, box: element.getBoundingClientRect() }))
      .filter(({ box }) => box.width < 24 || box.height < 24)
      .map(
        ({ element, box }) =>
          `${element.getAttribute("aria-label") ?? (element.textContent.trim() || element.id)}: ` +
          `${box.width} by ${box.height}`,
      ),
  );
  for (const problem of small) fail(`${label}: small target, ${problem}`);
}

/** Names of the links, buttons and checkboxes on the screen, without the simulated part. */
export async function controls(page) {
  return page.evaluate(() =>
    [...document.querySelectorAll("a[href], button, input[type=checkbox], input[type=radio]")]
      .filter((element) => element.checkVisibility() && !element.closest(".prototype, .skip-link"))
      .map(
        (element) =>
          element.getAttribute("aria-label") ??
          (element.labels?.[0] ?? element).textContent.replace(/\s+/g, " ").trim(),
      ),
  );
}

/**
 * Waits until an open dialog is on the screen. When a field has focus and the window shrinks,
 * as it does after `inspect`, react-aria believes that there is a keyboard on the screen, and
 * keeps the next dialog transparent until it knows whether that keyboard opens.
 */
async function waitForDialog(page, label) {
  await page
    .waitForFunction(() =>
      [...document.querySelectorAll(".overlay, .modal")].every(
        (element) => getComputedStyle(element).opacity !== "0",
      ),
    )
    .catch(() => fail(`${label}: the dialog never becomes visible`));
}

/**
 * What every screen must satisfy, in any state: policy, width, accessibility, notices and
 * times. `buttons` is false for the one page that has none, and `simulated` for the interface of
 * a real server, which has no notice of simulated data.
 */
export async function inspect(page, label, { buttons = true, simulated = true } = {}) {
  await waitForDialog(page, label);
  // Two of them would make each other unreachable.
  const windows = await page.evaluate(
    () => [...document.querySelectorAll(".modal")].filter((each) => each.checkVisibility()).length,
  );
  if (windows > 1) fail(`${label}: ${windows} windows at the same time`);
  for (const v of await page.evaluate(() => window.__cspViolations)) {
    fail(`${label}: CSP violation: ${v}`);
  }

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
  if (pressable.touchAction === null) {
    if (buttons) fail(`${label}: no react-aria button to check its style`);
  } else {
    if (!pressable.style || !pressable.nonce)
      fail(`${label}: react-aria style missing or without the nonce`);
    // Chrome reports "pan-x pan-y pinch-zoom" by its equivalent, "manipulation".
    if (!["manipulation", "pan-x pan-y pinch-zoom"].includes(pressable.touchAction)) {
      fail(`${label}: react-aria style not applied (touch-action: ${pressable.touchAction})`);
    }
  }

  const overflow = await page.evaluate(() => {
    const boxes = [document.documentElement, ...document.querySelectorAll(".modal")];
    return Math.max(...boxes.map((b) => b.scrollWidth - b.clientWidth));
  });
  if (overflow > 0) fail(`${label}: scrolls horizontally by ${overflow}px`);

  const notices = await page.getByText("Prototype with simulated data.").count();
  if (notices !== (simulated ? 1 : 0)) {
    fail(`${label}: the notice of simulated data is ${simulated ? "missing" : "there"}`);
  }
  await checkBars(page, label);
  await checkTimes(page, label);
  await checkTargets(page, label);

  // In a window as tall as the content nothing is scrolled under a fixed bar, which would
  // keep axe from knowing the background of a text. With a dialog open, the window grows only
  // to fit it: axe does not recognize a small dialog in the middle of a very tall window.
  const size = page.viewportSize();
  const height = await page.evaluate(() => {
    // The ones that wait behind another are on the page too, without being shown.
    const dialog = [...document.querySelectorAll(".modal")].find((each) => each.checkVisibility());
    return dialog === undefined ? 20_000 : dialog.scrollHeight + 100;
  });
  await page.setViewportSize({ width: size.width, height: Math.max(size.height, height) });
  // A list may be longer than that: from the top, the notices cover none of it.
  await page.evaluate(() => scrollTo(0, 0));
  const axe = await runAxe(page);
  await page.setViewportSize(size);
  for (const v of axe.violations) fail(`${label}: axe ${v}`);
  for (const n of axe.contrastIncomplete)
    fail(`${label}: axe could not decide the contrast of ${n}`);
  if (axe.contrastPasses === 0) fail(`${label}: axe checked the contrast of no element`);
  return axe.contrastPasses;
}

/**
 * Presses Tab through the whole page. Every control that can be seen must receive focus,
 * show it, and not be covered by something else while it has it.
 */
export async function checkTabOrder(page, label) {
  // The window may have just got another size, and the bars move when the page is drawn again.
  await drawn(page);
  await page.evaluate(() => {
    window.__reached = new Set();
    document.activeElement?.blur();
    // Starts from the top, wherever the last click was.
    document.body.tabIndex = -1;
    document.body.focus();
    document.body.removeAttribute("tabindex");
  });
  const expected = await page.evaluate(
    () =>
      [...document.querySelectorAll("a[href], button, input, select, textarea, summary")].filter(
        (el) => el.checkVisibility() && !el.disabled && !(el.type === "radio" && !el.checked),
      ).length,
  );
  let steps = 0;
  for (; steps < expected + 5; steps++) {
    await page.keyboard.press("Tab");
    const problem = await page.evaluate(() => {
      const el = document.activeElement;
      if (el === null || el === document.body) return "end";
      window.__reached.add(el);
      const name = el.getAttribute("aria-label") ?? el.textContent.trim() ?? el.id;
      const style = getComputedStyle(el);
      if (style.outlineStyle === "none" || parseFloat(style.outlineWidth) < 2) {
        return `"${name}" shows no focus`;
      }
      const box = el.getBoundingClientRect();
      const at = document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2);
      if (at === null || !(el.contains(at) || at.contains(el))) return `"${name}" is covered`;
      return null;
    });
    if (problem === "end") break;
    if (problem !== null) fail(`${label}: with the keyboard, ${problem}`);
  }
  const missed = await page.evaluate(() =>
    [...document.querySelectorAll("a[href], button, input, select, textarea, summary")]
      .filter((el) => el.checkVisibility() && !el.disabled && !(el.type === "radio" && !el.checked))
      .filter((el) => !window.__reached.has(el))
      .map((el) => el.getAttribute("aria-label") ?? (el.textContent.trim() || el.id)),
  );
  for (const name of missed) fail(`${label}: Tab never reaches "${name}"`);
  return expected;
}
