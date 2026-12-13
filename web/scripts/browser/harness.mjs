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

/** Password of the simulated accounts (src/mock/state.ts). */
export const password = "prototype-only";

const failures = [];
export const failureCount = () => failures.length;
export function fail(message) {
  failures.push(message);
  console.error(`FAIL ${message}`);
}

/** Starts scripts/serve and returns its address and a function that stops it. */
export async function startServer() {
  const child = spawn("go", ["run", "./scripts/serve"], { stdio: ["pipe", "pipe", "inherit"] });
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

/** Opens a page and records every CSP violation, console error and failed request. */
export async function open(context, url, label) {
  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  page.on("console", (msg) => {
    if (msg.type() === "error" || msg.type() === "warning") {
      fail(`${label}: console ${msg.type()}: ${msg.text()}`);
    }
  });
  page.on("pageerror", (error) => fail(`${label}: page error: ${error.message}`));
  page.on("requestfailed", (req) => fail(`${label}: request failed: ${req.url()}`));
  page.on("request", (req) => {
    if (new URL(req.url()).origin !== new URL(url).origin) {
      fail(`${label}: request to another origin: ${req.url()}`);
    }
  });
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

/** Waits until nothing on the page is being loaded. */
export async function settle(page) {
  await page.locator(".loading").waitFor({ state: "detached" });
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

/** Goes to another address without loading the page again, which would end the session. */
export async function goTo(page, path) {
  await page.evaluate((to) => {
    // The state that the router of the interface keeps in each entry of the history.
    const idx = (history.state?.idx ?? 0) + 1;
    history.pushState({ usr: null, key: `test${idx}`, idx }, "", to);
    dispatchEvent(new PopStateEvent("popstate"));
  }, path);
  await page.waitForFunction((to) => location.pathname === to, path.split("?")[0]);
  await page.locator("h1").waitFor();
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

/** What every screen must satisfy, in any state: policy, width, accessibility and notice. */
export async function inspect(page, label) {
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
    fail(`${label}: no react-aria button to check its style`);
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

  if ((await page.getByText("Prototype with simulated data.").count()) !== 1) {
    fail(`${label}: the notice of simulated data is missing`);
  }

  // In a window as tall as the content nothing is scrolled under a fixed bar, which would
  // keep axe from knowing the background of a text. With a dialog open, the window grows only
  // to fit it: axe does not recognize a small dialog in the middle of a very tall window.
  const size = page.viewportSize();
  const height = await page.evaluate(() => {
    const dialog = document.querySelector(".modal");
    return dialog === null ? 20_000 : dialog.scrollHeight + 100;
  });
  await page.setViewportSize({ width: size.width, height: Math.max(size.height, height) });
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
      [...document.querySelectorAll("a[href], button, input, select, textarea")].filter(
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
    [...document.querySelectorAll("a[href], button, input, select, textarea")]
      .filter((el) => el.checkVisibility() && !el.disabled && !(el.type === "radio" && !el.checked))
      .filter((el) => !window.__reached.has(el))
      .map((el) => el.getAttribute("aria-label") ?? (el.textContent.trim() || el.id)),
  );
  for (const name of missed) fail(`${label}: Tab never reaches "${name}"`);
  return expected;
}
