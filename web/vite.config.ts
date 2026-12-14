import react from "@vitejs/plugin-react";
import type { Plugin } from "vite";
import { defineConfig } from "vitest/config";

/** Opens the page with simulated data, in place of the one that asks the server. */
const simulatedEntry: Plugin = {
  name: "simulated-entry",
  transformIndexHtml: {
    order: "pre",
    handler: (html) => {
      const page = html.replace("/src/main.tsx", "/src/simulated.tsx");
      if (page === html) throw new Error("index.html does not load /src/main.tsx");
      return page;
    },
  },
};

export default defineConfig(({ mode }) => ({
  plugins: [react(), ...(mode === "simulated" ? [simulatedEntry] : [])],
  base: "/",
  build: {
    // The Go package web/ embeds dist/, and only it: the simulated data never goes there.
    outDir: mode === "simulated" ? "node_modules/.cache/simulated" : "dist",
    emptyOutDir: true,
    // Assets are always separate files: the content security policy does not allow data: URLs.
    assetsInlineLimit: 0,
    sourcemap: false,
  },
  server: {
    // Outside the mode "simulated", the calls of the API go to a local server.
    proxy: {
      "/api": "http://127.0.0.1:2080",
    },
  },
  test: {
    environment: "jsdom",
    setupFiles: ["src/test/setup.ts"],
    include: ["src/**/*.test.{ts,tsx}"],
    restoreMocks: true,
    // Only to notice a test that stopped. The slowest flow takes 3 seconds alone, and took more
    // than 30 while other checks used every processor.
    testTimeout: 300_000,
    hookTimeout: 300_000,
    coverage: {
      provider: "v8",
      include: ["src/**/*.{ts,tsx}"],
      exclude: [
        "src/**/*.test.{ts,tsx}",
        "src/test/**",
        "src/main.tsx",
        "src/simulated.tsx",
        "src/vite-env.d.ts",
      ],
      reporter: ["text", "html", "json-summary"],
      reportsDirectory: "coverage",
      thresholds: {
        statements: 70,
        branches: 70,
        functions: 70,
        lines: 70,
      },
    },
  },
}));
