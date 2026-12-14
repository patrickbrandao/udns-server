import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { createBrowserRouter } from "react-router";
import { RouterProvider } from "react-router/dom";
import { ExtrasContext, type Extras } from "./layout/extras";
import { routes } from "./routes";
import "./styles.css";

/** Draws the interface in the page. */
export function start(extras: Extras = {}): void {
  const container = document.getElementById("root");
  if (container === null) {
    throw new Error("The page has no #root element.");
  }
  createRoot(container).render(
    <StrictMode>
      <ExtrasContext value={extras}>
        <RouterProvider router={createBrowserRouter(routes)} />
      </ExtrasContext>
    </StrictMode>,
  );
}
