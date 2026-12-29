import { render, screen } from "@testing-library/react";
import userEvent, { type UserEvent } from "@testing-library/user-event";
import { createMemoryRouter, RouterProvider } from "react-router";
import { api } from "../api/client";
import { ExtrasContext } from "../layout/extras";
import { simulatedExtras } from "../mock/extras";
import { simulatedPassword } from "../mock/state";
import { routes } from "../routes";

/** Renders the whole interface at the given address, with nobody signed in. */
export function renderAt(path: string) {
  const router = createMemoryRouter(routes, { initialEntries: [path] });
  return {
    router,
    user: userEvent.setup(),
    ...render(
      <ExtrasContext value={simulatedExtras}>
        <RouterProvider router={router} />
      </ExtrasContext>,
    ),
  };
}

/** Renders the whole interface at the given address, with a simulated account signed in. */
export async function renderAs(
  username:
    "admin" | "editor" | "viewer" | "newcomer" | "acme-admin" | "acme-viewer" | (string & {}),
  path: string,
) {
  await api.login(username, simulatedPassword);
  const result = renderAt(path);
  await screen.findByRole("heading", { level: 1 });
  return result;
}

/**
 * Adds a text to a field at once. Each key that `user.type` presses is four events, a wait and
 * a new drawing of the page, which add up to most of the time of a long flow: it is only for
 * the tests about typing itself.
 */
export async function paste(user: UserEvent, field: HTMLElement, text: string): Promise<void> {
  await user.click(field);
  await user.paste(text);
}
