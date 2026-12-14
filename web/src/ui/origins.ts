import type { Origin } from "../api/types";

/** Where a change came from, as people say it. */
export const origins: Record<Origin, string> = {
  web: "web interface",
  api: "API",
  mcp: "MCP",
  dns_update: "DNS UPDATE",
  cli: "command line",
  server: "the server itself",
};
