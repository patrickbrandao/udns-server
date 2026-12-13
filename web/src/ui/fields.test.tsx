import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { describe, expect, it } from "vitest";
import { paste, renderAs, renderAt } from "../test/render";
import { untrusted } from "../untrusted";
import { Data, phrase } from "./Data";
import { TemporaryPasswordField, TextAreaField, TextField } from "./fields";

const warning = /It has characters that cannot be seen/;
const secret = "correct\u200bhorse\u202ebattery";

/** Everything that the page says, also to who cannot see it. */
function everythingSaid(): string {
  const attributes = [...document.querySelectorAll("*")].flatMap((element) =>
    // The value of an input is what was typed in it: the browser draws dots in its place.
    [...element.attributes].filter(({ name }) => name !== "value").map(({ value }) => value),
  );
  return [document.body.textContent, document.title, ...attributes].join("\n");
}

function expectSecretKept() {
  expect(screen.queryByText(warning)).toBeNull();
  for (const part of ["correct", "horse", "battery", "U+200B", "U+202E"]) {
    expect(everythingSaid()).not.toContain(part);
  }
}

describe("a password with characters that cannot be seen", () => {
  it("is not written on the page by its field", async () => {
    function Example() {
      const [value, setValue] = useState("");
      return <TextField label="Password" type="password" value={value} onChange={setValue} />;
    }
    const user = userEvent.setup();
    render(<Example />);
    const field = screen.getByLabelText<HTMLInputElement>("Password");
    await paste(user, field, secret);
    expect(field.value).toBe(secret);
    expect(field.getAttribute("aria-describedby")).toBeNull();
    expectSecretKept();
  });

  it("is not written on the page of the sign-in", async () => {
    const { user } = renderAt("/login");
    const field = await screen.findByLabelText<HTMLInputElement>("Password");
    await paste(user, field, secret);
    expect(field.value).toBe(secret);
    expectSecretKept();
  });

  it("is not written on the page where it is changed", async () => {
    const { user } = await renderAs("admin", "/password");
    for (const label of ["Current password", "New password", "Repeat the new password"]) {
      await paste(user, screen.getByLabelText(label), secret);
    }
    expectSecretKept();
  });

  it("is told only to who asks to see it, when it is for somebody else", async () => {
    function Example() {
      const [value, setValue] = useState("");
      return <TemporaryPasswordField value={value} onChange={setValue} />;
    }
    const user = userEvent.setup();
    render(<Example />);
    await paste(user, screen.getByLabelText("Temporary password"), secret);
    expectSecretKept();
    await user.click(screen.getByLabelText("Show the password"));
    expect(screen.getByText(warning)).toBeDefined();
    await user.click(screen.getByLabelText("Show the password"));
    expectSecretKept();
  });
});

describe("another field with them", () => {
  it.each([
    ["one line", TextField],
    ["several lines", TextAreaField],
  ])("says which they are: %s", async (_, Field) => {
    function Example() {
      const [value, setValue] = useState("");
      return <Field label="Name" value={value} onChange={setValue} />;
    }
    const user = userEvent.setup();
    render(<Example />);
    await paste(user, screen.getByLabelText("Name"), "ad\u200bmin");
    const text = screen.getByText(warning);
    expect(text.querySelector(".mark")?.getAttribute("data-mark")).toBe("U+200B");
    expect(screen.getByLabelText("Name").getAttribute("aria-describedby")).toBe(text.id);
  });
});

describe("a text that has data in it", () => {
  const hebrew = "שלום is in use.";

  it("is drawn from left to right only when it is a sentence of the API", () => {
    const { container } = render(<Data sentence value={untrusted(hebrew)} />);
    expect(container.querySelector("bdi")?.getAttribute("dir")).toBe("ltr");
    const { container: name } = render(<Data value={untrusted("שלום")} />);
    // Without it, a name has the direction of its own letters.
    expect(name.querySelector("bdi")?.hasAttribute("dir")).toBe(false);
  });

  it("has its marks also when a component takes it as a string", () => {
    const { container } = render(<>{phrase(`${hebrew}\u202e`)}</>);
    expect(container.querySelector("bdi")?.getAttribute("dir")).toBe("ltr");
    expect(container.querySelector(".mark")?.getAttribute("data-mark")).toBe("U+202E");
    expect(container.textContent).toBe(`${hebrew}\u202e`);
  });

  it("is left as it is when it is already drawn", () => {
    const { container } = render(<>{phrase(<b>x</b>)}</>);
    expect(container.querySelector("b")?.textContent).toBe("x");
    expect(container.querySelector("bdi")).toBeNull();
  });
});
