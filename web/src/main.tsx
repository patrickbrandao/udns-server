import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { createBrowserRouter } from "react-router";
import { RouterProvider } from "react-router/dom";
import { ExtrasContext } from "./layout/extras";
import { simulatedExtras } from "./mock/extras";
import { routes } from "./routes";
import "./styles.css";

const container = document.getElementById("root");
if (container === null) {
  throw new Error("The page has no #root element.");
}

createRoot(container).render(
  <StrictMode>
    <ExtrasContext value={simulatedExtras}>
      <RouterProvider router={createBrowserRouter(routes)} />
    </ExtrasContext>
  </StrictMode>,
);
