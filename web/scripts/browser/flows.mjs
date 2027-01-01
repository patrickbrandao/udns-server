// The main flow of each screen of specs/011 and at least one error, with the checks of
// `inspect` on the dialogs and states that only appear along the way.
import {
  barsStay,
  checkBars,
  checkTabOrder,
  drawn,
  expectErrors,
  fail,
  goTo,
  inspect,
  newContext,
  openAs,
  open,
  password,
  settle,
} from "./harness.mjs";

const button = (scope, name) => scope.getByRole("button", { name, exact: true });
const dialogOf = (page, name) => page.getByRole("dialog", { name, exact: true });

/** Opens the prototype controls, changes them and closes them. */
async function control(page, change) {
  await showControls(page, true);
  await change(page);
  await showControls(page, false);
}

/**
 * A notice that comes moves the button, and a press that ends out of it does nothing: so this looks
 * at what the button says, and not only at the press.
 */
async function showControls(page, open) {
  const toggle = button(page, "Prototype controls");
  for (let presses = 0; (await toggle.getAttribute("aria-expanded")) !== String(open); presses++) {
    if (presses === 5) throw new Error(`the prototype controls do not ${open ? "open" : "close"}`);
    await toggle.click();
    await drawn(page);
  }
}
const answers = (page, value) =>
  control(page, () => page.getByLabel("Answers of the API").selectOption(value));
const serverState = (page, value) =>
  control(page, () => page.getByLabel("State of this server").selectOption(value));

const discard = (page) => dialogOf(page, "Discard what was not saved?");

/** Where the focus is, when it is not lost. */
async function expectFocusKept(page, when, label) {
  await page
    .waitForFunction(() => document.activeElement !== document.body)
    .catch(() => fail(`${label}: ${when}, the focus is lost`));
}

/** The focus is on the control with this name. */
async function expectFocusOn(page, name, when, label) {
  await page
    .waitForFunction((want) => document.activeElement?.textContent.trim() === want, name)
    .catch(() => fail(`${label}: ${when}, the focus is not on "${name}"`));
}

async function heading(page, name) {
  await page.getByRole("heading", { level: 1, name, exact: true }).waitFor();
  await settle(page);
}

async function signInAndPassword({ context, base, check, label }) {
  const page = await open(context, `${base}/zones/example.net`, label);
  await heading(page, "Sign in");
  await page.getByLabel("User name").fill("admin");
  await page.getByLabel("Password").fill("wrong");
  await button(page, "Sign in").click();
  await page.getByText("The user name or the password is wrong.").waitFor();
  await check(page, "sign-in refused");
  await page.getByLabel("User name").fill("newcomer");
  await page.getByLabel("Password").fill(password);
  await button(page, "Sign in").click();

  await heading(page, "Change password");
  await page.getByLabel("Current password").fill(password);
  await page.getByLabel("New password", { exact: true }).fill("newcomer-1234");
  await page.getByLabel("Repeat the new password").fill("newcomer-1234");
  await button(page, "Change password").click();
  await page.getByText("The password cannot contain the user name.").waitFor();
  await check(page, "password refused");
  await page.getByLabel("New password", { exact: true }).fill("a long phrase of mine");
  await page.getByLabel("Repeat the new password").fill("a long phrase of mine");
  await button(page, "Change password").click();
  // The address asked for at the start belongs to a zone this account cannot see.
  await heading(page, "Zone not found");
  await goTo(page, "/zones", "Zones");
  await page.getByText("No zone was assigned to your account yet.").waitFor();
  await check(page, "no zones");
  const stored = await page.evaluate(() => localStorage.length + sessionStorage.length);
  if (stored !== 0) fail(`${label}: the interface stored something in the browser`);
}

async function zones({ context, base, check, label }) {
  const page = await openAs(context, base, "admin", "/zones", label);
  await button(page, "Next page").click();
  await page.getByRole("link", { name: "tenant-110.example.net" }).waitFor();
  await page.getByLabel("Find a zone").fill("shop");
  await page.getByText("Showing 1–1 of 1 zone.").waitFor();

  await page.getByRole("link", { name: "New zone", exact: true }).click();
  await heading(page, "New zone");
  await page.getByLabel("Zone name").fill("example.net");
  await page.getByLabel("Name servers").fill("ns1.example.net\nns2.example.net");
  await page.getByLabel("Contact").fill("hostmaster@example.net");
  await button(page, "Create zone").click();
  await page.getByText("The zone example.net already exists.").waitFor();
  await check(page, "zone that exists");
  await page.getByLabel("Zone name").fill("new.example");
  await page.getByLabel("Contact").fill(`${"x".repeat(64)}@example.net`);
  await button(page, "Create zone").click();
  await page.getByText('The part before the "@" has at most 63 bytes in a DNS name.').waitFor();
  await check(page, "contact that does not fit");
  await page.getByLabel("Contact").fill("first.last@example.net");
  await button(page, "Create zone").click();
  await heading(page, "new.example Records");
  await page.getByText("ns1.example.net. first\\.last.example.net. ").waitFor();
  await button(page, "Edit @ SOA").click();
  const soa = dialogOf(page, "Edit @ SOA");
  const contact = await soa.getByLabel("Contact").inputValue();
  if (contact !== "first.last@example.net") fail(`${label}: the contact is "${contact}"`);
  await soa.getByText("In the record: first\\.last.example.net.").waitFor();
  await check(page, "contact of the SOA record");
  await button(soa, "Cancel").click();

  await page.getByRole("link", { name: "Settings" }).click();
  await button(page, "Delete zone…").click();
  const dialog = dialogOf(page, "Delete zone");
  await dialog.getByLabel("Type new.example to confirm").fill("new");
  await button(dialog, "Delete zone").click();
  await dialog.getByText("Type new.example exactly to continue.").waitFor();
  await check(page, "deletion without the name");
  await dialog.getByLabel("Type new.example to confirm").fill("new.example");
  await button(dialog, "Delete zone").click();
  await heading(page, "Zones");

  await answers(page, "failing");
  await page.getByText("Could not load zones").waitFor();
  await check(page, "list that fails");
  await answers(page, "empty");
  await page.getByText("There are no zones yet.").waitFor();
  await check(page, "empty list");
  await answers(page, "slow");
  await page.getByRole("link", { name: "Accounts" }).click();
  await page.getByText("Loading accounts…").waitFor();
  await check(page, "list being loaded");
}

async function records({ context, base, check, label }) {
  const page = await openAs(context, base, "editor", "/zones/example.net", label);
  await page.getByText(/A at this name was saved later/).waitFor();

  await button(page, "Delete status CNAME").click();
  await button(page, "Edit www A").click();
  const form = dialogOf(page, "Edit www A");
  await check(page, "record form");
  await form.getByLabel("TTL").fill("120");
  await page.keyboard.press("Escape");
  await discard(page).getByText("What you typed for www A").waitFor();
  await check(page, "question about what was typed");
  await page.keyboard.press("Escape");
  await discard(page).waitFor({ state: "detached" });
  if ((await form.getByLabel("TTL").inputValue()) !== "120")
    fail(`${label}: the typed TTL was lost`);
  await button(form, "Add another record").click();
  await button(form, "Add to pending changes").click();
  await form.getByText("IPv4 address is required.").waitFor();
  await check(page, "record form with an error");
  await form.getByLabel("IPv4 address").last().fill("192.0.2.12");
  await button(form, "Add to pending changes").click();
  await page.getByText("2 pending changes", { exact: true }).waitFor();
  await check(page, "pending changes");

  await control(page, () => page.getByLabel(/^Somebody else changes/).check());
  await button(page, "Save changes").click();
  const review = dialogOf(page, "Review pending changes");
  await review.getByText("2 changes need a decision.").waitFor();
  await check(page, "conflict");
  const mine = review.getByRole("region", { name: "Your value of www A" });
  const current = review.getByRole("region", { name: "Current value of www A" });
  if (!(await mine.innerText()).includes("192.0.2.12"))
    fail(`${label}: the typed value was lost in the conflict`);
  if (!(await current.innerText()).includes("TTL 900"))
    fail(`${label}: the conflict does not show the current value`);
  await button(mine, "Use your value of www A").click();
  await button(review, "Keep the current value of status CNAME").click();
  await button(review, "Save 1 change").click();
  await page.getByText("1 change saved.").waitFor();
  await page.getByText("192.0.2.12").waitFor();
  await expectFocusKept(page, "after saving", label);

  // The answer is lost after the change is made: the page does not know it, and asks again.
  await button(page, "Delete docs CNAME").click();
  await control(page, () => page.getByLabel(/^The answer to my next change is lost/).check());
  await button(page, "Save changes").click();
  await review.getByText("The changes may have been saved").waitFor();
  await check(page, "changes without an answer");
  await button(review, "Save 1 change").click();
  await page.getByText("The change was already saved.").waitFor();
  await expectFocusKept(page, "after a change that was already saved", label);

  // Data that looks like HTML is only text.
  const markup = '<img data-hostile src="x" onerror="alert(1)">';
  const stored = `"${markup.replaceAll('"', '\\"')}"`;
  await button(page, "Edit _dmarc TXT").click();
  const text = dialogOf(page, "Edit _dmarc TXT");
  await text.getByLabel("Text", { exact: true }).fill(markup);
  await button(text, "Add to pending changes").click();
  await page.getByText(stored).waitFor();
  await button(page, "Save changes").click();
  await page.getByText("1 pending change", { exact: true }).waitFor({ state: "detached" });
  await page.getByText(stored).waitFor();
  if ((await page.locator("[data-hostile]").count()) > 0)
    fail(`${label}: a TXT record became HTML`);

  await button(page, "Add record set").click();
  const added = dialogOf(page, "New record set");
  for (const type of await added
    .getByLabel("Type", { exact: true })
    .locator("option")
    .allInnerTexts()) {
    await added.getByLabel("Type", { exact: true }).selectOption({ label: type });
    await check(page, `form of ${type.split(" ")[0]}`);
  }
  await added.getByLabel("Type", { exact: true }).selectOption("CNAME");
  await added.getByLabel("Name").fill("www");
  await added.getByLabel("Target").fill("www.example.org.");
  await button(added, "Add to pending changes").click();
  await button(page, "Save changes").click();
  await review
    .getByText(/cannot have CNAME and/)
    .first()
    .waitFor();
  await check(page, "invalid zone");
  await button(review, "Close").click();
  await page.getByRole("link", { name: "Zones", exact: true }).click();
  await discard(page).getByText("1 change to example.net").waitFor();
  await button(discard(page), "Discard").click();
  await heading(page, "Zones");
}

async function reverseZone({ context, base, check, label }) {
  const page = await openAs(context, base, "admin", "/zones/new-reverse", label);
  const block = page.getByLabel("Block of addresses");
  await page.getByLabel("Name servers").fill("ns1.example.net");
  await page.getByLabel("Contact").fill("hostmaster@example.net");
  await block.fill("2001:db8::1/32");
  await button(page, "Create zone").click();
  await page.getByText(/is not the first address/).waitFor();
  await check(page, "invalid block");
  await block.fill("198.18.0.0/22");
  await page.getByText("3.18.198.in-addr.arpa").waitFor();
  await block.fill("198.51.100.128/25");
  await page.getByText("This block is smaller than /24").waitFor();
  await check(page, "small block");
  await button(page, "Create zone").click();
  await heading(page, "128/25.100.51.198.in-addr.arpa Records");
}

async function dnssec({ context, base, check, label }) {
  const page = await openAs(context, base, "admin", "/zones/example.org/dnssec", label);
  const digest = await page
    .locator("dt", { hasText: /^Digest$/ })
    .locator("+ dd code")
    .innerText();
  await button(page, "Copy digest").click();
  await page.getByText("Copied: digest.").waitFor();
  const copied = await page.evaluate(() => navigator.clipboard.readText());
  if (copied !== digest) fail(`${label}: copied "${copied}", want "${digest}"`);

  await button(page, "Confirm the DS").click();
  const dialog = dialogOf(page, "Confirm the DS");
  await page.evaluate(() => window.scrollTo(0, 0));
  await check(page, "question");
  await button(dialog, "Cancel").click();
  await answers(page, "failing");
  await button(page, "Confirm the DS").click();
  await button(dialog, "The DS is published").click();
  await dialog.getByText("The server could not read its database.").waitFor();
  await check(page, "refused action");
  await button(dialog, "Cancel").click();
  await answers(page, "normal");
  await button(page, "Confirm the DS").click();
  await button(dialog, "The DS is published").click();
  await page.getByText("Signed, and the DS is confirmed").waitFor();

  await button(page, "Change the key").click();
  await button(dialogOf(page, "Change the key"), "Start the change").click();
  await page.getByText("Changing the key: step 2 of 5").waitFor();
  await control(page, () => button(page, "End DNSSEC waiting periods").click());
  await page.getByText("Changing the key: step 3 of 5").waitFor();
  await button(page, "Confirm the new DS").click();
  await check(page, "question with the TTL");
  await button(dialogOf(page, "Confirm the new DS"), "The new DS is published").click();
  await page.getByText("Changing the key: step 4 of 5").waitFor();
}

async function history({ context, base, check, label }) {
  const page = await openAs(context, base, "editor", "/zones/example.net/history", label);
  await page
    .getByRole("button", { name: /^Show \d+ change/ })
    .first()
    .click();
  await check(page, "open batch");
  await page.getByRole("button", { name: /^Restore the previous value of www A/ }).click();
  const restore = dialogOf(page, "Restore a record set");
  await button(restore, "Restore 1 set").waitFor();
  await check(page, "restoration");
  await button(restore, "Restore 1 set").click();
  await page.getByText("Restored as a new change.").waitFor();

  await page
    .getByRole("button", { name: /^Undo this batch/ })
    .last()
    .click();
  const undo = dialogOf(page, "Undo a batch");
  await undo.getByText("A zone needs its SOA record.").waitFor();
  if (await button(undo, "Restore 2 sets").isEnabled())
    fail(`${label}: offers a restoration that the server refuses`);
  await check(page, "restoration that is not valid");
}

async function accounts({ context, base, check, label }) {
  const page = await openAs(context, base, "admin", "/users", label);
  await button(page, "New account").click();
  const form = dialogOf(page, "New account");
  await form.getByLabel("User name").fill("viewer");
  await form.getByLabel("Temporary password").fill("a temporary phrase");
  await button(form, "Create account").click();
  await form.getByText("The account viewer already exists.").waitFor();
  await check(page, "account that exists");
  await form.getByLabel("User name").fill("grace");
  await button(form, "Create account").click();
  await heading(page, "Account grace");
  await page.getByLabel("Give access to the zone").fill("example.net");
  await page.getByLabel("As", { exact: true }).selectOption("editor");
  await button(page, "Give access").click();
  await button(page, "Make viewer in example.net").waitFor();
  await check(page, "account with a zone");

  await goTo(page, "/users/admin", "Account admin");
  await page.getByLabel("Administrator").uncheck();
  await button(page, "Save").click();
  await page.getByText(/This is the last active administrator/).waitFor();
  await check(page, "last administrator");
}

/** A name with what cannot be seen: the page shows it, and a copy of it is still the same name. */
async function disguisedName({ page, check, label }) {
  const name = "safe\u202egnp\u200b.exe";
  await button(page, "New token").click();
  const form = dialogOf(page, "New API token");
  await form.getByLabel("Name", { exact: true }).fill(name);
  await form.getByText("It has characters that cannot be seen:").waitFor();
  await check(page, "name with hidden characters");
  await form.getByLabel("Zone names").fill("example.net");
  await button(form, "Create token").click();
  await button(page.getByRole("dialog"), "I have copied it").click();
  const shown = page.locator("th bdi");
  await shown.waitFor();
  const seen = await shown.evaluate((element) => {
    const marks = [...element.querySelectorAll(".mark")];
    const letters = [...element.childNodes].map((node) => {
      const range = document.createRange();
      range.selectNodeContents(node);
      const { left, top, bottom } = range.getClientRects()[0];
      return { left, middle: (top + bottom) / 2, bottom };
    });
    getSelection().selectAllChildren(element);
    document.execCommand("copy");
    getSelection().removeAllRanges();
    return {
      names: marks.map((mark) => getComputedStyle(mark, "::before").content),
      visible: marks.every((mark) => mark.getBoundingClientRect().width > 20),
      // Each part starts after the one before it, or on the next line: nothing turned the line around.
      ordered: letters.every(
        (at, i) => i === 0 || at.middle > letters[i - 1].bottom || at.left >= letters[i - 1].left,
      ),
    };
  });
  if (seen.names.join() !== '"U+202E","U+200B"' || !seen.visible)
    fail(`${label}: the marks of the hidden characters are ${seen.names.join()}`);
  if (!seen.ordered) fail(`${label}: a name changes the order of its own letters`);
  const copied = await page.evaluate(() => navigator.clipboard.readText());
  if (copied !== name)
    fail(`${label}: copied ${JSON.stringify(copied)}, want ${JSON.stringify(name)}`);
  await button(page, "Revoke safe[U+202E]gnp[U+200B].exe").click();
  await check(page, "question about a name with hidden characters");
  await button(dialogOf(page, "Revoke token"), "Revoke token").click();
  await shown.waitFor({ state: "detached" });
}

async function tokensAndKeys({ context, base, check, label }) {
  const page = await openAs(context, base, "editor", "/account", label);
  await button(page, "New token").click();
  const form = dialogOf(page, "New API token");
  await form.getByLabel("Name", { exact: true }).fill("lego");
  await form.getByLabel("Role").selectOption("editor");
  await form.getByLabel("Zone names").fill("example.org");
  await button(form, "Create token").click();
  await form.getByText(/cannot do more than your account/).waitFor();
  await check(page, "token above the account");
  await form.getByLabel("Zone names").fill("example.net");
  await button(form, "Create token").click();
  const secret = dialogOf(page, "Token lego created");
  await secret.waitFor();
  await check(page, "token shown once");
  await page.keyboard.press("Escape");
  if (!(await secret.isVisible())) fail(`${label}: Escape closed the only view of the token`);
  await button(secret, "I have copied it").click();
  await expectFocusOn(page, "New token", "after the token was shown", label);
  await button(page, "Revoke lego").click();
  await button(dialogOf(page, "Revoke token"), "Revoke token").click();
  await page.getByText("Token lego revoked.").waitFor();
  await disguisedName({ page, check, label });

  await goTo(page, "/zones/example.net/tsig-keys", "example.net TSIG keys");
  await button(page, "New key").click();
  const key = dialogOf(page, "New TSIG key");
  await key.getByLabel("Name", { exact: true }).fill("certbot-web1");
  await button(key, "Create key").click();
  await key.getByText("This zone already has a key with this name.").waitFor();
  await check(page, "key that exists");
  await key.getByLabel("Name", { exact: true }).fill("certbot-web2");
  await button(key, "Create key").click();
  await button(dialogOf(page, "Key certbot-web2.example.net created"), "I have copied it").click();
  await expectFocusOn(page, "New key", "after the key was shown", label);
  await button(page, "Delete certbot-web2").waitFor();

  // The form covers the list on a phone: it says what is there, and keeps what was typed.
  await control(page, () => page.getByLabel(/^The answer to my next change is lost/).check());
  await button(page, "New key").click();
  await key.getByLabel("Name", { exact: true }).fill("certbot-web3");
  await button(key, "Create key").click();
  await key.getByText("The list has the key certbot-web3, created on").waitFor();
  await button(key, "Read what is there now").click();
  await key.getByText("The list has the key certbot-web3, created on").waitFor();
  await check(page, "key whose answer was lost");
  if ((await key.getByLabel("Name", { exact: true }).inputValue()) !== "certbot-web3")
    fail(`${label}: the name of the key was lost with its answer`);
}

async function servers({ context, base, check, label }) {
  const page = await openAs(context, base, "admin", "/servers", label);
  for (const [state, text] of [
    ["delayed", /ns1 is delayed/],
    ["partial", /ns1 reaches 2 of the other 3/],
    ["waiting", /still making its first copy/],
    ["isolated", /ns1 is isolated/],
  ]) {
    await serverState(page, state);
    await page.getByText(text).waitFor();
    await check(page, `server ${state}`);
  }
  await button(page, "Retire ns4-old").click();
  const dialog = dialogOf(page, "Retire server");
  await button(dialog, "Retire server").click();
  await dialog.getByText("Type ns4-old exactly to continue.").waitFor();
  await check(page, "retirement without the name");
  await dialog.getByLabel("Type ns4-old to confirm").fill("ns4-old");
  await button(dialog, "Retire server").click();
  await page.getByText("ns4-old is no longer part of the group.").waitFor();
  await expectFocusKept(page, "after retiring a server", label);
}

/** The notices stay on the screen in a long page, and nothing that has focus is behind them. */
async function notices({ context, base, check, label }) {
  const page = await openAs(context, base, "admin", "/logs", label);
  await button(page, "Turn debug mode on").click();
  await page.getByText(/Debug mode is on until/).waitFor();
  await serverState(page, "isolated");
  await page.getByText(/ns1 is isolated/).waitFor();
  await goTo(page, "/zones/example.net", "example.net Records");
  await check(page, "isolated server in a long page");
  await checkTabOrder(page, label);
  await page.getByText(/ns1 is isolated/).click();
  await page.getByText(/It still answers queries/).waitFor();
  await check(page, "isolated server, with details");

  // Every notice at once, on the smallest phone: each is on the screen, or opens with the keyboard.
  await page.getByText(/ns1 is isolated/).click();
  await goTo(page, "/logs", "Query logging and debug");
  await button(page, "Turn query logging on").click();
  const turnedOn = page.getByText("Query logging is on. Debug mode is on.");
  await turnedOn.waitFor();
  await goTo(page, "/zones/example.net", "example.net Records");
  const size = page.viewportSize();
  await page.setViewportSize({ width: 320, height: 568 });
  for (const text of ["Prototype with simulated data.", /ns1 is isolated/, turnedOn]) {
    const notice = typeof text === "object" && "isVisible" in text ? text : page.getByText(text);
    const box = await notice.boundingBox();
    if (box === null || box.y < 0 || box.y + box.height > 568)
      fail(`${label}: "${await notice.innerText()}" is out of a small screen`);
  }
  await check(page, "every notice on a small phone");
  await turnedOn.locator("xpath=ancestor::summary").focus();
  await page.keyboard.press("Enter");
  const links = ["Change query logging", "Change debug mode"];
  for (const name of links) {
    await page.keyboard.press("Tab");
    await expectFocusOn(page, name, "with the notices open", label);
    const box = await page.getByRole("link", { name }).boundingBox();
    if (box === null || box.y < 0 || box.y + box.height > 568)
      fail(`${label}: "${name}" is out of a small screen`);
  }
  // They are longer than their part of the screen, which scrolls by itself.
  await page.evaluate(() => document.querySelector(".notices").scrollTo(0, 0));
  await check(page, "every notice on a small phone, with details");
  await checkTabOrder(page, `${label}, small phone`);

  // The same with the page enlarged to 400%, and with a change that waits at the bottom.
  await turnedOn.click();
  await button(page, "Delete www AAAA").click();
  await page.getByText("1 pending change", { exact: true }).waitFor();
  for (const height of [256, 200]) {
    const screen = `320 by ${height}`;
    await page.setViewportSize({ width: 320, height });
    await check(page, `every notice, ${screen}`);
    await checkTabOrder(page, `${label}, ${screen}`);
  }
  // The order of focus is the same in both runs of the flow, and it takes most of the time.
  if (size.width === 1280) await smallScreens({ page, label });
  await reviewOverNotices({ page, check, label });
  await noticeThatComes({ page, label });
  await messageAboveTheBar({ page, label });
  await page.setViewportSize(size);
}

/** Every notice and a change that waits: nothing with focus is behind them, whatever the screen. */
async function smallScreens({ page, label }) {
  const sizes = [
    [320, 400, false],
    [320, 450, false],
    [320, 568, false],
    [360, 400, false],
    [360, 568, true],
    [360, 800, true],
  ];
  // Some rows are enough to scroll, and each control is a press of Tab at each size.
  await page.getByLabel("Type", { exact: true }).selectOption("A");
  // The total of the whole list is there until the other one comes.
  const another = button(page, "Edit www AAAA").or(button(page, "Edit @ MX"));
  await another.first().waitFor({ state: "detached" });
  await page.getByText(/record sets?\.$/).waitFor();
  for (const [width, height, stay] of sizes) {
    const screen = `${label}, ${width} by ${height}`;
    await countBarMoves(page);
    await page.setViewportSize({ width, height });
    await checkBars(page, screen);
    if ((await barsStay(page)) !== stay) fail(`${screen}: the bars ${stay ? "scroll" : "stay"}`);
    await checkTabOrder(page, screen);
    // What somebody opens does not take away from the screen what was there.
    const isolated = page.locator("summary", { hasText: "ns1 is isolated" });
    await isolated.click();
    await checkBars(page, `${screen}, with details`);
    if ((await barsStay(page)) !== stay) fail(`${screen}: opening the details moves the bars`);
    await isolated.click();
    const moves = await page.evaluate(() => window.__barMoves);
    if (moves > 1) fail(`${screen}: the bars change ${moves} times`);
  }
  await page.getByLabel("Type", { exact: true }).selectOption("");
  await another.first().waitFor();
}

/** Counts how many times the notices start or stop following the page, from now on. */
async function countBarMoves(page) {
  await page.evaluate(() => {
    const notices = document.querySelector(".notices");
    const position = () => getComputedStyle(notices).position;
    window.__barMoves = 0;
    let last = position();
    window.__barObserver?.disconnect();
    window.__barObserver = new MutationObserver(() => {
      if (position() !== last) window.__barMoves++;
      last = position();
    });
    window.__barObserver.observe(document.documentElement, { attributes: true });
  });
}

/** Whether the middle of an element is on the screen, and nothing is over it. */
const isOnScreen = (locator) =>
  locator.evaluate((element) => {
    const box = element.getBoundingClientRect();
    const at = document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2);
    return at !== null && element.contains(at);
  });

/** How many changes the review has here: many more than what fits on any of the screens. */
const manyChanges = 12;

/** Marks record sets to be deleted until there are that many changes. One waits already. */
async function addChanges(page) {
  const boxes = page.locator("tr:not([data-mark=deleted])", {
    has: page.getByRole("cell", { name: "A", exact: true }),
  });
  for (let i = 0; i < manyChanges - 1; i++) await boxes.nth(i).getByRole("checkbox").check();
  await button(page, "Delete").click();
  await page.getByText(`${manyChanges} pending changes`, { exact: true }).waitFor();
}

/**
 * Goes through the review with the Tab key, until what saves, up again and back: the state of the
 * server is on the screen all the way, and covers nothing that has the focus.
 */
async function stateInTheWay({ page, review, state, screen }) {
  const save = button(review, `Save ${manyChanges} changes`);
  const hasFocus = (at) => at.evaluate((element) => element === document.activeElement);
  const press = async (key) => {
    await page.keyboard.press(key);
    const focused = page.locator(":focus");
    const name = await focused.evaluate((e) => e.getAttribute("aria-label") ?? e.textContent);
    if (!(await isOnScreen(focused))) fail(`${screen}: "${name}" is covered in the review`);
    if (!(await isOnScreen(state)))
      fail(`${screen}: the state is out of the screen with the focus on "${name}"`);
  };
  const goTo = async (key, at) => {
    for (let steps = 0; !(await hasFocus(at)); steps++) {
      if (steps > 4 * manyChanges) throw new Error(`${screen}: ${key} never reaches its end`);
      await press(key);
    }
  };
  await goTo("Tab", save);
  await goTo("Shift+Tab", review.getByRole("button").first());
  // From the first one, this goes around to the last one.
  await press("Shift+Tab");
  if (!(await hasFocus(save))) fail(`${screen}: what saves is not the last one`);
  // What has the focus is whole on the screen, and not only its middle.
  const [line, last] = [await state.boundingBox(), await save.boundingBox()];
  if (
    line.y < 0 ||
    last.y < line.y + line.height ||
    last.y + last.height > page.viewportSize().height
  )
    fail(`${screen}: the state and what saves are not on the screen together`);
}

/**
 * What is about to be saved says the state of the server, whatever the dialog covers, from when it
 * opens until the focus gets to what saves. The bar says it only where the notices scroll with the
 * page.
 */
async function reviewOverNotices({ page, check, label }) {
  await page.setViewportSize({ width: 1280, height: 800 });
  // The one that says what was turned on goes over the dialogs for some seconds.
  await dismissMessage(page);
  await addChanges(page);
  for (const [width, height, repeats] of [
    [360, 400, true],
    [360, 568, false],
    [360, 800, false],
    [412, 915, false],
    [767, 800, false],
    [768, 800, false],
    [1280, 800, false],
  ]) {
    const screen = `${label}, ${width} by ${height}`;
    await page.setViewportSize({ width, height });
    await drawn(page);
    const bar = page.getByRole("region", { name: "Pending changes" });
    const state = { hasText: "ns1 is isolated." };
    if ((await bar.locator("p", state).isVisible()) !== repeats)
      fail(`${screen}: the bar ${repeats ? "does not say" : "repeats"} the state`);
    await button(bar, "Review").click();
    const review = dialogOf(page, "Review pending changes");
    await review.waitFor();
    await drawn(page);
    for (const line of [state, { hasText: "Simulated data" }]) {
      const found = review.locator("p", line);
      if ((await found.count()) !== 1 || !(await isOnScreen(found)))
        fail(`${screen}: the review does not show "${line.hasText}"`);
    }
    await stateInTheWay({ page, review, state: review.locator("p", state), screen });
    if (width < 768) await check(page, `review over the notices, ${width} by ${height}`);
    await button(review, "Close").click();
    await review.waitFor({ state: "detached" });
  }
}

/** A notice that comes while something is open in the others is on the screen at once. */
async function noticeThatComes({ page, label }) {
  await page.setViewportSize({ width: 360, height: 568 });
  await serverState(page, "synchronized");
  await page.locator("summary", { hasText: "ns1 is isolated" }).waitFor({ state: "detached" });
  await button(page, "Prototype controls").click();
  for (const [state, text] of [
    ["isolated", "ns1 is isolated"],
    ["delayed", "ns1 is delayed"],
  ]) {
    await page.evaluate(() => document.querySelector(".notices").scrollTo(0, 0));
    await page.getByLabel("State of this server").selectOption(state);
    const notice = page.locator("summary", { hasText: text });
    await notice.waitFor();
    await drawn(page);
    if (!(await barsStay(page))) fail(`${label}: the open controls move the bars`);
    if (!(await isOnScreen(notice))) fail(`${label}: "${text}" comes out of the screen`);
  }
  await button(page, "Prototype controls").click();
  await serverState(page, "isolated");
}

/** Closes the message in the corner, when it did not leave by itself yet. */
async function dismissMessage(page) {
  await page.evaluate(() => document.querySelector(".toasts button")?.click());
  await page.locator(".toast").waitFor({ state: "detached" });
}

/** A message in the corner does not cover what saves the changes. */
async function messageAboveTheBar({ page, label }) {
  for (const [width, height] of [
    [1280, 800],
    [360, 568],
  ]) {
    await page.setViewportSize({ width, height });
    // It stays for some seconds only, so this looks for it since before it comes.
    const gap = page.waitForFunction(() => {
      const message = document.querySelector(".toast")?.getBoundingClientRect();
      if (message === undefined) return undefined;
      return {
        of: document.querySelector(".pending").getBoundingClientRect().top - message.bottom,
      };
    });
    await control(page, () => button(page, "End DNSSEC waiting periods").click());
    if ((await (await gap).jsonValue()).of < 0)
      fail(`${label}, ${width} by ${height}: a message covers the pending changes`);
    await dismissMessage(page);
  }
}

/** Makes every page with an instant in it fail to be drawn, or work again. */
const breakDates = (page, broken) =>
  page.evaluate((broken) => {
    window.__toISOString ??= Date.prototype.toISOString;
    Date.prototype.toISOString = broken
      ? () => {
          throw new Error("provoked by the test");
        }
      : window.__toISOString;
  }, broken);

/** A page that fails to be drawn, and then the frame around it. */
async function errorPage({ context, base, label }) {
  const page = await openAs(context, base, "admin", "/users", label);
  expectErrors(page, /provoked by the test|React Router caught|error boundary/i);
  await breakDates(page, true);
  await page.getByRole("link", { name: "Servers" }).click();
  await heading(page, "Something went wrong");
  await page.getByRole("link", { name: "Sign out" }).waitFor();
  await breakDates(page, false);
  await inspect(page, `${label}, page inside the frame`);
  await checkTabOrder(page, label);
  await page.getByRole("link", { name: "Try again" }).click();
  await heading(page, "Servers");
  // The notice of the state says since when: it is in the frame, which then fails too.
  await serverState(page, "isolated");
  await page.getByText(/ns1 is isolated/).waitFor();
  await breakDates(page, true);
  await page.getByRole("link", { name: "Zones" }).click();
  await page.getByRole("link", { name: "Reload the interface" }).waitFor();
  await heading(page, "Something went wrong");
  await breakDates(page, false);
  await inspect(page, `${label}, error page`, { buttons: false });
}

async function logs({ context, base, check, label }) {
  const page = await openAs(context, base, "admin", "/logs", label);
  await page.getByLabel("Keep debug mode on for").selectOption("4");
  await button(page, "Turn debug mode on").click();
  await page.getByText(/Debug mode is on until/).waitFor();
  await button(page, "Turn query logging on").click();
  await page.getByText("Query logging is on. Debug mode is on.").click();
  await page.getByText(/Every query to this server is being logged/).waitFor();
  await page.getByText(/Debug mode is on until/).waitFor();
  await check(page, "logging on");
  await page.getByRole("link", { name: "Logged queries" }).click();
  await heading(page, "Logged queries");
  await button(page, "Load more").click();
  await page.getByText("120 in total.").waitFor();
  await page.getByLabel("Zone", { exact: true }).fill("shop.example.com");
  await page.getByText("40 in total.").waitFor();
  await check(page, "logged queries filtered");
  await page.getByLabel("Limit", { exact: true }).fill("0");
  await button(page, "Export queries").click();
  await page.getByText("Enter a whole number from 1 to 1000.").waitFor();
  await page.getByLabel("Limit", { exact: true }).fill("10");
  await page.getByLabel("Format", { exact: true }).selectOption("csv");
  await button(page, "Export queries").click();
  await page.getByText("Query log exported as CSV.").waitFor();
  await page.getByLabel("Format", { exact: true }).selectOption("ndjson");
  await button(page, "Export queries").click();
  await page.getByText("Query log exported as NDJSON.").waitFor();
  await check(page, "logged queries exported");
  await answers(page, "failing");
  await page.getByText("Could not load the query log").waitFor();
  await check(page, "logged queries that fail");
  await answers(page, "normal");
  await page.getByRole("link", { name: "Audit" }).click();
  await heading(page, "Audit");
  await page.getByText("debug.enable").waitFor();
  await page.getByLabel("Account", { exact: true }).fill("editor");
  await page.getByText("2 in total.").waitFor();
  await page.getByRole("link", { name: "Access" }).click();
  await heading(page, "Access");
  await button(page, "Load more").click();
  await page.getByText("130 in total.").waitFor();
  await answers(page, "failing");
  await page.getByText("Could not load the access log").waitFor();
  await check(page, "access log that fails");
  await page.getByRole("link", { name: "Audit" }).click();
  await page.getByText("Could not load the audit log").waitFor();
  await check(page, "audit log that fails");
  await answers(page, "normal");
  await goTo(page, "/logs", "Query logging and debug");
  await answers(page, "failing");
  await page.getByText("The server could not read its database.").first().waitFor();
  await check(page, "logging that fails");
}

/** The session ends in the middle of an edit, and nothing typed is lost. */
async function endOfSession({ context, base, check, label }) {
  const page = await openAs(context, base, "editor", "/zones/example.net", label);
  await button(page, "Delete docs CNAME").click();
  await button(page, "Prototype controls").click();
  await button(page, "End my session").click();
  const dialog = dialogOf(page, "Your session has ended");
  await dialog.getByLabel("Password").fill("wrong");
  await button(dialog, "Sign in").click();
  await dialog.getByText("The user name or the password is wrong.").waitFor();
  await check(page, "session that ended");
  if ((await page.getByText("The server is not answering").count()) > 0)
    fail(`${label}: the end of the session is shown as a server that does not answer`);
  await button(dialog, "Use another account").click();
  await discard(page).getByText("1 change to example.net").waitFor();
  await button(discard(page), "Keep editing").click();
  await dialog.getByLabel("Password").fill(password);
  await button(dialog, "Sign in").click();
  await dialog.waitFor({ state: "detached" });
  await settle(page);
  await page.getByText("1 pending change", { exact: true }).waitFor();
}

async function transfers({ context, base, check, label }) {
  const page = await openAs(context, base, "admin", "/zones/example.net/transfers", label);
  await heading(page, "example.net Transfers");
  await button(page, "Add NOTIFY target").click();
  await page.getByLabel("NOTIFY target 1 address").fill("198.51.100.10");
  await page.getByLabel("NOTIFY target 1 port").fill("53");
  await button(page, "Add transfer rule").click();
  await page.getByLabel("Transfer rule 1 CIDRs").fill("198.51.100.0/24");
  await page.getByLabel("Notify zone NS records").check();
  await button(page, "Save transfer configuration").click();
  await page.getByText("Transfer configuration saved.").waitFor();
  await button(page, "Send NOTIFY").click();
  await page.getByText("NOTIFY sent to 1 target(s).").waitFor();
  await check(page, "primary transfer config");

  await goTo(page, "/zones/new", "New zone");
  await page.getByLabel("Zone name").fill("sec-flow.example");
  await page.getByLabel("Zone kind").selectOption("secondary");
  await page.getByLabel("Primary 1 address").fill("192.0.2.10");
  await page.getByLabel("ZONEMD validation").selectOption("warn");
  await button(page, "Create zone").click();
  await heading(page, "sec-flow.example Records");
  await page.getByRole("link", { name: "Transfers" }).click();
  await heading(page, "sec-flow.example Transfers");
  await page.getByLabel("Minimum refresh").fill("120");
  await page.getByLabel("Maximum refresh").fill("3600");
  await button(page, "Save transfer configuration").click();
  await page.getByText("Transfer configuration saved.").waitFor();
  await button(page, "Resync now").click();
  await page.getByText("Zone resynchronization triggered.").waitFor();
  await check(page, "secondary transfers");

  await goTo(page, "/zones/new", "New zone");
  await page.getByLabel("Zone name").fill("cat-flow.example");
  await page.getByLabel("Zone kind").selectOption("catalog");
  await page.getByLabel("Name servers").fill("ns1.example.net");
  await page.getByLabel("Contact").fill("hostmaster@example.net");
  await button(page, "Create zone").click();
  await heading(page, "cat-flow.example Records");
  await page.getByRole("link", { name: "Transfers" }).click();
  await heading(page, "cat-flow.example Transfers");
  await page.getByLabel("Member zone").fill("member1.example");
  await page.getByLabel("Group").fill("eu");
  await button(page, "Add member").click();
  await page.getByText("Catalog member member1.example saved.").waitFor();
  await check(page, "catalog members");
  await button(page, "Remove member member1.example").click();
  const removeDialog = dialogOf(page, "Remove catalog member");
  await removeDialog.waitFor();
  await check(page, "remove catalog member");
  await button(removeDialog, "Remove member").click();
  await page.getByText("Catalog member member1.example removed.").waitFor();
}

async function recordGroups({ context, base, check, label }) {
  const page = await openAs(context, base, "admin", "/record-groups", label);
  await heading(page, "Record groups");
  await page.getByRole("link", { name: "std-site-01" }).waitFor();
  await check(page, "record groups list");

  // Create group with duplicate name error first, then valid new group.
  await button(page, "New record group").click();
  const createDialog = dialogOf(page, "New record group");
  await createDialog.getByLabel("Name", { exact: true }).fill("std-site-01");
  await button(createDialog, "Create record group").click();
  await createDialog.getByText("A record group with this name already exists.").waitFor();
  await check(page, "duplicate record group");
  await createDialog.getByLabel("Name", { exact: true }).fill("edge-web");
  await createDialog.getByLabel("Description", { exact: true }).fill("Edge web defaults");
  await button(createDialog, "Create record group").click();
  await heading(page, "edge-web Records");

  // Add a TXT record with {{zone}} and merge=true plus an A record, preview impact, and save.
  await button(page, "Add record set").click();
  const txtDialog = dialogOf(page, "New record set");
  await txtDialog.getByLabel("Name", { exact: true }).fill("@");
  await txtDialog.getByLabel("Type", { exact: true }).selectOption("TXT");
  await txtDialog.getByLabel("Text", { exact: true }).fill("v=spf1 a:{{zone}} ~all");
  await txtDialog.getByLabel("Merge with higher-precedence records").check();
  await check(page, "group TXT record form with {{zone}} and merge");
  await button(txtDialog, "Add to pending changes").click();

  await button(page, "Add record set").click();
  const recDialog = dialogOf(page, "New record set");
  await recDialog.getByLabel("Name", { exact: true }).fill("edge");
  await recDialog.getByLabel("Type", { exact: true }).selectOption("A");
  await recDialog.getByLabel("IPv4 address", { exact: true }).fill("192.0.2.77");
  await recDialog.getByLabel("Merge with higher-precedence records").check();
  await button(recDialog, "Add to pending changes").click();
  await button(page, "Preview impact").click();
  const preview = dialogOf(page, "Review & preview impact");
  await preview.getByText("Impact preview: 0 linked zones").waitFor();
  await check(page, "group impact preview");
  await button(preview, "Save 2 changes").click();
  await page.getByText("2 changes saved.").waitFor();

  // Attach edge-web to example.net.
  await page.getByRole("link", { name: "Linked zones", exact: true }).click();
  await heading(page, "edge-web Linked zones");
  await button(page, "Attach to zones").click();
  const attachDialog = dialogOf(page, "Attach record group to zones");
  await attachDialog.getByLabel("Filter zones", { exact: true }).fill("example.net");
  await attachDialog.getByLabel("example.net", { exact: true }).check();
  await check(page, "attach record group dialog");
  await button(attachDialog, "Attach to zone").click();
  await page.getByText("Attached record group to 1 target.").waitFor();
  await check(page, "linked zones after attach");

  // Verify expanded {{zone}} merged TXT and inherited A record on example.net, then override A locally.
  await goTo(page, "/zones/example.net?type=TXT", "example.net Records");
  await page.getByText('"v=spf1 a:example.net ~all"').waitFor();
  await page.getByText("Merged").waitFor();
  await goTo(page, "/zones/example.net?name=edge", "example.net Records");
  await page.getByText("Group: edge-web").waitFor();
  await check(page, "inherited group record on zone");
  await button(page, "Override locally edge A").click();
  const overrideDialog = dialogOf(page, "Override edge A locally");
  await overrideDialog.getByLabel("IPv4 address", { exact: true }).fill("198.51.100.77");
  await overrideDialog.getByLabel("Override groups (block group merge)").check();
  await check(page, "override locally dialog");
  await button(overrideDialog, "Add to pending changes").click();
  await button(page, "Save changes").click();
  await page.getByText("1 change saved.").waitFor();
  await page.getByText("Overrides groups").waitFor();

  // Detach with materialize from Linked zones.
  await goTo(page, "/record-groups/edge-web/zones", "edge-web Linked zones");
  await button(page, "Detach example.net").click();
  const detachDialog = dialogOf(page, "Detach record group");
  await detachDialog.getByLabel("Materialize records into target zones").check();
  await check(page, "detach with materialize dialog");
  await button(detachDialog, "Detach and materialize").click();
  await page.getByText("Detached and materialized records into 1 target.").waitFor();

  // Group history & restore preview.
  await page.getByRole("link", { name: "History", exact: true }).click();
  await heading(page, "edge-web History");
  await page
    .getByRole("button", { name: /^Show \d+ change/ })
    .first()
    .click();
  await check(page, "group history");

  // Group settings: update description and force-delete std-site-01 (409 group_in_use -> force=true).
  await goTo(page, "/record-groups/std-site-01/settings", "std-site-01 Settings");
  await page.getByLabel("Description", { exact: true }).fill("Updated standard profile");
  await button(page, "Save settings").click();
  await page.getByText("Record group settings saved.").waitFor();
  await button(page, "Delete record group…").click();
  const delDialog = dialogOf(page, "Delete record group");
  await delDialog.getByLabel("Type std-site-01 to confirm").fill("std-site-01");
  await button(delDialog, "Delete record group").click();
  await delDialog.getByText("Could not delete the record group").waitFor();
  await check(page, "group in use error");
  await delDialog.getByLabel("Force detach and delete").check();
  await button(delDialog, "Force detach and delete").click();
  await heading(page, "Record groups");
}

async function tenantsAndMatrix({ context, base, check, label }) {
  const page = await openAs(context, base, "admin", "/tenants", label);
  await check(page, "tenants list");

  await button(page, "New tenant").click();
  const newDialog = dialogOf(page, "New tenant");
  await newDialog.getByLabel("Slug", { exact: true }).fill("delta");
  await newDialog.getByLabel("Name", { exact: true }).fill("Delta Hosting");
  await newDialog.getByLabel("Max zones", { exact: true }).fill("4");
  await newDialog.getByLabel("Allowed zone suffixes", { exact: true }).fill("delta.example");
  await check(page, "new tenant dialog");
  await button(newDialog, "Create tenant").click();
  await heading(page, "Tenant delta");
  await check(page, "tenant detail");

  await page.getByLabel("Add existing account", { exact: true }).fill("viewer");
  await button(page, "Add tenant member").click();
  await page.getByText(/viewer is now tenant_viewer in tenant/).waitFor();
  await button(page, "Permissions for viewer").click();
  const permDialog = page.getByRole("dialog");
  await permDialog.waitFor();
  await check(page, "member permissions dialog");
  await button(permDialog, "Done").click();

  await button(page, "Delete tenant…").click();
  const delDialog = dialogOf(page, "Delete tenant");
  await delDialog.getByLabel("Type the tenant slug to confirm", { exact: true }).fill("delta");
  await button(delDialog, "Delete tenant").click();
  await delDialog.getByText("Could not delete the tenant").waitFor();
  await check(page, "tenant in use error");
  await delDialog.getByLabel("Force remove members and delete", { exact: true }).check();
  await button(delDialog, "Delete tenant").click();
  await heading(page, "Tenants");

  // UserPage 3-section granular permissions matrix.
  await goTo(page, "/users/editor", "Account editor");
  await button(page, "Configure example.net").click();
  const panel = page.getByRole("region", { name: "Configure example.net" });
  await panel.waitFor();
  await panel.getByLabel("Specific views", { exact: true }).check();
  await panel.getByLabel("Default view role", { exact: true }).selectOption("viewer");
  await panel.getByLabel("Manage views", { exact: true }).check();
  await check(page, "granular zone permissions matrix");
  await button(panel, "Save permissions").click();
  await page.getByText(/Granular permissions for editor in example\.net saved\./).waitFor();
}

async function privateKeys({ context, base, check, label }) {
  const page = await openAs(context, base, "admin", "/keys", label);
  await heading(page, "DNSSEC Keys");
  await page.getByRole("link", { name: "example.net", exact: true }).waitFor();
  await check(page, "DNSSEC keys inventory");

  // Import a DNSSEC key (BIND v1.3) on an unsigned zone from /zones/shop.example.com/dnssec.
  await goTo(page, "/zones/shop.example.com/dnssec", "shop.example.com DNSSEC");
  await button(page, "Import key").click();
  const impDlg = dialogOf(page, "Import DNSSEC key for shop.example.com");
  await impDlg
    .getByLabel("Private key (PEM or BIND v1.3)")
    .fill(
      "Private-key-format: v1.3\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
    );
  await impDlg.getByLabel("DS is already published at the registrar").check();
  await check(page, "DNSSEC import dialog");
  await button(impDlg, "Import key").click();
  await page.getByText("DNSSEC key imported and activated.").waitFor();

  // Export DNSSEC private key under F23 default policy (no reauth prompt, plaintext default, optional encrypted).
  await page.getByRole("button", { name: /^Export private key \d+$/ }).click();
  const expDlg = page.getByRole("dialog", { name: /^Export DNSSEC private key / });
  await expDlg.waitFor();
  await expDlg.getByLabel("Export format", { exact: true }).selectOption("pkcs8_encrypted_pem");
  await expDlg.getByLabel("Encryption passphrase", { exact: true }).fill("browser-passphrase-1234");
  await expDlg
    .getByLabel("Repeat encryption passphrase", { exact: true })
    .fill("browser-passphrase-1234");
  await check(page, "DNSSEC export dialog");
  await button(expDlg, "Export private key").click();
  await expDlg.getByText("Copy or download this private key now").waitFor();
  await check(page, "DNSSEC exported key shown");
  await button(expDlg, "I have saved it").click();

  // Global TSIG Keys tab: import Base64 secret, edit scope, rotate, and export.
  await goTo(page, "/keys/tsig", "TSIG Keys");
  await check(page, "TSIG keys inventory");
  await button(page, "New TSIG key").click();
  const tsigDlg = dialogOf(page, "New TSIG key");
  await tsigDlg.getByLabel("Zone", { exact: true }).selectOption("example.net");
  await tsigDlg.getByLabel("Import existing Base64 secret").check();
  await tsigDlg.getByLabel("Name", { exact: true }).fill("xfr-sync");
  await tsigDlg
    .getByLabel("Existing secret (Base64)")
    .fill("QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=");
  await check(page, "TSIG import dialog");
  await button(tsigDlg, "Create key").click();
  await button(dialogOf(page, "Key xfr-sync.example.net created"), "I have copied it").click();

  await button(page, "Edit scope of xfr-sync.example.net").click();
  const editDlg = dialogOf(page, "Edit scope of xfr-sync.example.net");
  await editDlg.getByLabel("Only ACME challenges").uncheck();
  await button(editDlg, "Save scope").click();
  await page.getByText("Scope of xfr-sync.example.net updated.").waitFor();

  await button(page, "Rotate xfr-sync.example.net").click();
  const rotDlg = dialogOf(page, "Rotate TSIG key xfr-sync.example.net");
  await button(rotDlg, "Rotate secret").click();
  await button(dialogOf(page, "Key xfr-sync.example.net rotated"), "I have copied it").click();

  await button(page, "Export xfr-sync.example.net").click();
  const expTsigDlg = dialogOf(page, "Export TSIG key xfr-sync.example.net");
  await expTsigDlg.getByLabel("BIND key configuration stanza").check();
  await button(expTsigDlg, "Export secret").click();
  await expTsigDlg.getByText(/algorithm hmac-sha256;/).waitFor();
  await check(page, "TSIG exported BIND conf");
  await button(expTsigDlg, "I have saved it").click();

  // Server TLS & ACME tab: copy SHA-256, CSR generate + complete, ACME renew & roll.
  await goTo(page, "/keys/tls", "Server TLS & ACME");
  await check(page, "Server TLS & ACME");
  await button(page, "Copy SHA-256 fingerprint for XoT/XoQ pinning").click();
  await page.getByText("Copied: SHA-256 fingerprint for XoT/XoQ pinning.").waitFor();

  await page.getByLabel("Common name (CN)").fill("doh.example.net");
  await button(page, "Generate CSR").click();
  await page.getByText("Pending CSR awaiting signed certificate").waitFor();
  await check(page, "Server TLS pending CSR");
  const fakeCert = `${"-".repeat(5)}BEGIN CERTIFICATE${"-".repeat(5)}\nMIIBbrowserFlowCert==\n${"-".repeat(5)}END CERTIFICATE${"-".repeat(5)}\n`;
  await page.getByLabel("Signed certificate chain (PEM)").fill(fakeCert);
  await button(page, "Complete CSR").click();
  await page.getByText("Pending CSR completed and TLS certificate activated.").waitFor();

  await button(page, "Renew certificate").click();
  await page.getByText("ACME certificate renewal completed.").waitFor();
  await button(page, "Roll ACME account key").click();
  await button(dialogOf(page, "Roll ACME account key"), "Roll account key").click();
  await page.getByText("ACME account key rolled successfully.").waitFor();

  // System Keys tab: generate 32-byte secret and rotate master.key with force.
  await goTo(page, "/keys/system", "System Keys");
  await check(page, "System Keys");
  await button(page, "Generate secret").click();
  const genDlg = dialogOf(page, "Generated 32-byte secret");
  await genDlg.waitFor();
  await check(page, "System generated secret dialog");
  await button(genDlg, "I have copied it").click();

  await button(page, "Rotate master key").click();
  const reauthDlg = dialogOf(page, "Confirm your password");
  await reauthDlg.getByLabel("Current password").fill("wrong-password");
  await button(reauthDlg, "Confirm password").click();
  await reauthDlg.getByText("The current password is wrong.").waitFor();
  await check(page, "reauth wrong password");
  await reauthDlg.getByLabel("Current password").fill("prototype-only");
  await button(reauthDlg, "Confirm password").click();
  const rotMasterDlg = dialogOf(page, "Rotate master key");
  await rotMasterDlg
    .getByLabel(
      "I understand this atomically re-encrypts all secrets on this node under the new master key",
    )
    .check();
  await rotMasterDlg.getByLabel("Force rotation without recent backup").check();
  await check(page, "Rotate master key dialog");
  await button(rotMasterDlg, "Rotate master key").click();
  await page.getByText(/Master key rotated \(new fingerprint [0-9a-f]{16}\)\./).waitFor();

  // AccountPage: opt-in manage_keys / export_private_keys token scopes.
  await goTo(page, "/account", "Your account");
  await button(page, "New token").click();
  const tokDlg = dialogOf(page, "New API token");
  await tokDlg.getByLabel("Name", { exact: true }).fill("key-mgr-bot");
  await tokDlg.getByLabel("Role").selectOption("administrator");
  await tokDlg.getByLabel("All of yours").check();
  await tokDlg.getByLabel("Manage private keys (manage_keys)").check();
  await tokDlg.getByLabel("Export private keys (export_private_keys)").check();
  await tokDlg.getByLabel("Download zone certificates (download_zone_certificates)").check();
  await check(page, "Token dialog with opt-in key scopes");
  await button(tokDlg, "Create token").click();
  await button(dialogOf(page, "Token key-mgr-bot created"), "I have copied it").click();
  await page.getByText("Manage keys").waitFor();
  await page.getByText("Export private keys").waitFor();
  await page.getByText("Download zone certificates").waitFor();
}

async function zoneCertificatesAndPqcVault({ context, base, check, label }) {
  const page = await openAs(context, base, "admin", "/zones/example.net/certificate", label);
  await heading(page, "example.net Certificate");
  await page.getByText("Downloads & SHA-256 hashes").waitFor();
  await check(page, "F23 zone wildcard certificate");

  // Switch to PQC per-record certificate (mx1, ML-DSA-65) and verify PQC format selector.
  await page.getByLabel("Certificate", { exact: true }).selectOption("mx1");
  await page.getByLabel("PQC PKCS#8 format", { exact: true }).selectOption("expanded");
  await check(page, "F23 per-record ML-DSA-65 certificate");

  // Switch back to default, inspect history v1, renew, and create a new record cert.
  await page.getByLabel("Certificate", { exact: true }).selectOption("default");
  await button(page, "Inspect version 1").click();
  const histDlg = dialogOf(page, "Certificate version v1");
  await histDlg.waitFor();
  await check(page, "F23 historical version dialog");
  await button(histDlg, "Close").click();

  await button(page, "Check / Renew now").click();
  await page.getByText("Certificate check / renewal triggered.").waitFor();

  await button(page, "New record certificate").click();
  const newCertDlg = dialogOf(page, "New record certificate");
  await newCertDlg.getByLabel("Record name", { exact: true }).fill("www");
  await check(page, "F23 new record certificate dialog");
  await button(newCertDlg, "Create certificate").click();
  await page.getByText(/Record certificate .* created\./).waitFor();

  // Error flow 1 on CertificatePage: uploading an invalid non-PEM certificate chain returns 422.
  await button(page, "Upload manual certificate").click();
  const uploadDlg = dialogOf(page, "Upload manual certificate");
  await uploadDlg.getByLabel("Certificate chain (PEM)").fill("not-a-valid-pem-certificate");
  await button(uploadDlg, "Upload certificate").click();
  await uploadDlg
    .locator(".field-error", { hasText: "Provide a valid PEM certificate chain." })
    .waitFor();
  await check(page, "F23 invalid manual certificate PEM error");
  await button(uploadDlg, "Cancel").click();

  // Global Keys -> Zone Certificates: verify pagination bar (including per_page=all) and roll shared ACME account key.
  await goTo(page, "/keys/zone-certificates", "Zone Certificates");
  await page.getByLabel("Items per page").selectOption("all");
  await page.getByText(/Showing all \d+ zone certificates?\./).waitFor();
  await check(page, "F23 global Zone Certificates inventory");
  await button(page, "Roll account key for letsencrypt").click();
  const rollDlg = dialogOf(page, "Roll ACME account key (letsencrypt)");
  await check(page, "F23 roll ACME account key dialog");
  await button(rollDlg, "Roll account key").click();
  await page.getByText("Rolled ACME account key for profile letsencrypt.").waitFor();

  // Global Keys -> Managed Keys vault: verify pagination bar (per_page=all), 409 key_in_use error, create, rotate, CSR, download, delete.
  await goTo(page, "/keys/managed", "Managed Keys");
  await page.getByLabel("Items per page").selectOption("all");
  await page.getByText(/Showing all \d+ managed keys?\./).waitFor();
  await check(page, "F23 Managed Keys vault");

  // Error flow 2 on ManagedKeysPage: deleting a bound key (mx1-pqc) returns 409 key_in_use.
  await button(page, "Manage key mx1-pqc of example.net").click();
  const boundDlg = page.getByRole("dialog", { name: /^Managed key mx1-pqc/ });
  await boundDlg.waitFor();
  await button(boundDlg, "Delete key").click();
  const boundDelDlg = dialogOf(page, "Delete managed key");
  await button(boundDelDlg, "Delete key").click();
  await boundDelDlg.getByText("Could not delete managed key").waitFor();
  await check(page, "F23 managed key in use error");
  await button(boundDelDlg, "Cancel").click();
  await button(boundDlg, "Close").click();
  await button(page, "New managed key").click();
  const newKeyDlg = dialogOf(page, "New managed key");
  await newKeyDlg.getByLabel("Zone", { exact: true }).selectOption("example.net");
  await newKeyDlg.getByLabel("Key ID", { exact: true }).fill("browser-mldsa65");
  await newKeyDlg.getByLabel("Algorithm", { exact: true }).selectOption("ml-dsa-65");
  await check(page, "F23 new managed key dialog");
  await button(newKeyDlg, "Generate key").click();
  await page.getByText("Managed key browser-mldsa65 created.").waitFor();

  await button(page, "Manage key browser-mldsa65 of example.net").click();
  const detailDlg = page.getByRole("dialog", { name: /^Managed key browser-mldsa65/ });
  await detailDlg.waitFor();
  await check(page, "F23 managed key detail dialog");
  await button(detailDlg, "Rotate key version").click();
  const rotDlg = dialogOf(page, "Rotate browser-mldsa65");
  await rotDlg.getByLabel("Algorithm for new version", { exact: true }).selectOption("ml-dsa-87");
  await button(rotDlg, "Rotate key").click();
  await page.getByText("Rotated browser-mldsa65 to v2.").waitFor();

  await button(detailDlg, "Generate PKCS#10 CSR").click();
  const csrDlg = dialogOf(page, "Generate PKCS#10 CSR (browser-mldsa65)");
  await csrDlg.getByLabel("Common Name (CN)", { exact: true }).fill("edge.example.net");
  await button(csrDlg, "Generate CSR").click();
  await csrDlg.getByText(/BEGIN CERTIFICATE REQUEST/).waitFor();
  await check(page, "F23 generated PQC PKCS#10 CSR");
  await button(csrDlg, "Done").click();

  await button(detailDlg, "Download private key version 1").click();
  const expKeyDlg = dialogOf(page, "Download private key browser-mldsa65 v1");
  await expKeyDlg.getByLabel("PQC PKCS#8 encoding", { exact: true }).selectOption("both");
  await button(expKeyDlg, "Download private key").click();
  await expKeyDlg.getByText("Private key material").waitFor();
  await check(page, "F23 exported PQC private key");
  await button(expKeyDlg, "I have saved it").click();

  await button(detailDlg, "Delete key").click();
  await button(dialogOf(page, "Delete managed key"), "Delete key").click();
  await page.getByText("Managed key browser-mldsa65 deleted.").waitFor();
}

async function generateFlow({ context, base, check, label }) {
  const page = await openAs(context, base, "admin", "/zones/2.0.192.in-addr.arpa/generate", label);
  await heading(page, "2.0.192.in-addr.arpa Generate ($GENERATE)");
  await page.getByText(/\$GENERATE 1-254 \$ 3600 IN PTR host-\$\.example\.net\./).waitFor();
  await check(page, "reverse generate rules list");

  // Open New rule modal: CIDR block + Auto-link + 5+5 Live Preview on both zones.
  await button(page, "New rule").click();
  const dlg = dialogOf(page, "New $GENERATE rule");
  await dlg.getByLabel("CIDR block").check();
  await dlg.getByLabel("CIDR prefix", { exact: true }).fill("192.0.2.0/26");
  await dlg.getByLabel("Hostname template", { exact: true }).fill("pool-{ip-dash}.example.net.");
  await dlg.getByLabel("Auto-link forward/reverse zone").check();
  await dlg.getByLabel("Linked zone", { exact: true }).selectOption("example.net");
  await button(dlg, "Preview samples").click();
  await dlg.getByText(/64 entries/).waitFor();
  await dlg.getByRole("table", { name: "Paired zone (example.net)" }).waitFor();
  await check(page, "CIDR live preview 5+5");

  // Switch to BIND raw directive, trigger validation error, then create valid rule.
  await dlg.getByLabel("BIND syntax").check();
  await dlg.getByLabel("Use raw BIND $GENERATE directive").check();
  await dlg.getByLabel("BIND $GENERATE directive", { exact: true }).fill("not a directive");
  await button(dlg, "Create rule").click();
  await dlg.locator(".field-error").waitFor();
  await check(page, "invalid directive error");

  await dlg
    .getByLabel("BIND $GENERATE directive", { exact: true })
    .fill("$GENERATE 200-215 $ 600 IN PTR raw-$.example.net.");
  await dlg.getByLabel("Auto-link forward/reverse zone").uncheck();
  await button(dlg, "Create rule").click();
  await page.getByText("$GENERATE rule created (16 entries).").waitFor();

  // Edit with simulated 412 conflict + Read what is there now resync inside open modal.
  await control(page, () => page.getByLabel(/^Somebody else changes/).check());
  await button(page, "Edit generate rule gen-rev-1").click();
  const editDlg = dialogOf(page, "Edit $GENERATE rule gen-rev-1");
  await editDlg.getByLabel("Comment", { exact: true }).fill("Updated reverse pool");
  await button(editDlg, "Save rule").click();
  await editDlg.getByText("Could not save the rule").waitFor();
  await editDlg.getByText("Current directive").waitFor();
  await check(page, "generate rule 412 conflict");
  await button(editDlg, "Read what is there now").click();
  await button(editDlg, "Save rule").click();
  await page.getByText("$GENERATE rule saved.").waitFor();

  // Quick simulator ("Test IP or FQDN") -> 1-click Create explicit override -> RecordsPage.
  await page.getByLabel("IP address or FQDN", { exact: true }).fill("192.0.2.42");
  await button(page, "Test").click();
  const sim = page.getByRole("region", { name: "Simulation result" });
  await sim.getByText("$GENERATE").first().waitFor();
  await sim.getByText("Paired zone:").waitFor();
  await check(page, "simulator $GENERATE result with paired preview");

  await button(sim, "Create explicit override").click();
  const recDlg = dialogOf(page, "Override 42 PTR locally");
  await recDlg.getByLabel("Name", { exact: true }).fill("mail.example.net.");
  await check(page, "1-click explicit override dialog");
  await button(recDlg, "Add to pending changes").click();
  await button(page, "Save changes").click();
  await page.getByText("1 change saved.").waitFor();
  await page.getByRole("link", { name: "Manage $GENERATE rules" }).click();
  await heading(page, "2.0.192.in-addr.arpa Generate ($GENERATE)");
  await page.getByLabel("IP address or FQDN", { exact: true }).fill("192.0.2.42");
  await button(page, "Test").click();
  await page
    .getByRole("region", { name: "Simulation result" })
    .getByText("Explicit override")
    .waitFor();
  await check(page, "simulator explicit override result");
}

async function navigationTreeAndSearch({ context, base, check, label }) {
  const page = await openAs(context, base, "admin", "/zones", label);
  await page.getByText(/Showing 1–100 of \d+ zones\./).waitFor();

  // Configurable per_page + All mode virtualization on Zones.
  await page.getByLabel("Items per page").selectOption("25");
  await page.getByText(/Showing 1–25 of \d+ zones\./).waitFor();
  await button(page, "Next page").click();
  await page.getByText(/Showing 26–50 of \d+ zones\./).waitFor();
  await page.getByLabel("Items per page").selectOption("all");
  await page.getByText(/Showing all \d+ zones\./).waitFor();
  await check(page, "F22 zones All mode virtualized");

  // Switch to Domain Tree (/tree) via List | Tree toggle.
  await button(page, "Tree").click();
  await heading(page, "Domain tree");
  const tree = page.getByRole("tree", { name: "Domain tree" });
  await tree.getByRole("treeitem", { name: /^\.com\b/ }).click();
  await tree.getByRole("treeitem", { name: /^example\.com\b/ }).click();
  await tree.getByRole("treeitem", { name: /^shop\.example\.com\b/ }).click();
  await tree.getByRole("treeitem", { name: /^www\b/ }).waitFor();
  await check(page, "F22 domain tree expanded");

  // Expand Record groups branch and verify quick filter.
  await tree
    .getByRole("treeitem", { name: /^std-site-01\b/ })
    .last()
    .click();
  await tree.getByRole("treeitem", { name: /^Linked domains \(2\)/ }).waitFor();
  await page.getByLabel("Filter tree").fill("corp.example.net");
  await tree.getByRole("treeitem", { name: /^corp\.example\.net\b/ }).waitFor();
  await button(page, "Clear filter").click();

  // Global header search shortcut "/" + instant dropdown -> full /search page.
  await page.evaluate(() => document.activeElement?.blur());
  await page.keyboard.press("/");
  const globalInput = page.getByLabel("Search all records (shortcut / or Ctrl+K)");
  await globalInput.fill("www.example.net");
  const dropdown = page.getByRole("region", { name: "Quick search results" });
  await dropdown.getByText("192.0.2.10").first().waitFor();
  await check(page, "F22 global header search suggestions");
  await dropdown.getByRole("link", { name: /View all/ }).click();
  await heading(page, "Search records");
  await page.getByRole("table", { name: "Search results" }).waitFor();
  await check(page, "F22 search results");

  // Error flow: invalid RE2 regex (422 invalid_regex).
  await page.getByLabel("Match mode").selectOption("regex");
  await page.getByLabel("Query").fill("(?=bad)[unclosed");
  await button(page, "Search").click();
  await page.getByText("Invalid regular expression").waitFor();
  await check(page, "F22 invalid regex error");

  // $GENERATE deep-link from /search -> /zones/.../generate?rule=&test=.
  await page.getByLabel("Match mode").selectOption("auto");
  await page.getByLabel("Source").selectOption("generate");
  await page.getByLabel("Query").fill("app-5.example.net");
  await button(page, "Search").click();
  await page
    .getByRole("table", { name: "Search results" })
    .getByRole("link", { name: "app-5.example.net" })
    .click();
  await heading(page, "example.net Generate ($GENERATE)");
  await page.getByRole("region", { name: "Simulation result" }).waitFor();
  await check(page, "F22 generate deep-link");

  // Direct record deep-link highlighting (?highlight=host-250:A auto-locates across pages).
  await goTo(page, "/zones/big.example.net?highlight=host-250:A", "big.example.net Records");
  await page.getByText(/Highlighted record:/).waitFor();
  await check(page, "F22 deep-link record highlight");
}

export const flows = {
  "sign-in and password": signInAndPassword,
  zones,
  records,
  "reverse zone": reverseZone,
  DNSSEC: dnssec,
  transfers,
  "record groups": recordGroups,
  "tenants and permissions matrix": tenantsAndMatrix,
  "private keys": privateKeys,
  "zone certificates and PQC vault": zoneCertificatesAndPqcVault,
  $GENERATE: generateFlow,
  "navigation, tree and search": navigationTreeAndSearch,
  history,
  accounts,
  "tokens and TSIG keys": tokensAndKeys,
  servers,
  logs,
  "end of the session": endOfSession,
  "fixed notices": notices,
  "error page": errorPage,
};

/** Runs a flow in a context of its own and returns how many states were inspected. */
export async function runFlow(browser, base, name, theme, width) {
  const label = `flow ${name} (${theme}, ${width}px)`;
  const context = await newContext(browser, theme, width, {
    permissions: ["clipboard-read", "clipboard-write"],
  });
  let inspected = 0;
  const check = async (page, state) => {
    inspected++;
    await inspect(page, `${label}, ${state}`);
  };
  try {
    await flows[name]({ context, base, check, label });
    console.log(`ok ${label}: ${inspected} states inspected`);
  } catch (error) {
    fail(`${label}: ${error instanceof Error ? error.message : String(error)}`);
  } finally {
    await context.close();
  }
}
