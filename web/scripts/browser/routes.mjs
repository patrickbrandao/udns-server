// The addresses of src/routes.tsx, read from the file itself: a page added there and
// forgotten in screens.mjs makes the test fail.
import { createServer } from "vite";

function leaves(routes, parent = "") {
  return routes.flatMap((route) => {
    const path = `${parent}/${route.path ?? ""}`.replace(/\/+/g, "/");
    if (route.children) return leaves(route.children, path);
    return [path.length > 1 ? path.replace(/\/$/, "") : path];
  });
}

/** Address pattern of every page, such as "/zones/:zone/settings". */
export async function readRoutes() {
  const vite = await createServer({
    appType: "custom",
    logLevel: "error",
    optimizeDeps: { noDiscovery: true },
    server: { middlewareMode: true, hmr: false, watch: null, ws: false },
  });
  try {
    const { routes } = await vite.ssrLoadModule("/src/routes.tsx");
    return leaves(routes);
  } finally {
    await vite.close();
  }
}
