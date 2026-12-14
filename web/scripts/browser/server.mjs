// A real server for the browser test: the udns-server binary on free ports of 127.0.0.1, with a
// data folder of its own that is deleted at the end, and the interface of web/dist in front of it.
import { execFile, spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { promisify } from "node:util";
import { startServer } from "./harness.mjs";

const run = promisify(execFile);

/** The first administrator. */
export const first = { username: "admin", password: "an invented phrase" };

/** A port that nobody is using now. */
function freePort() {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

/** Compiles the server in a folder, and returns what starts one, and what deletes it all. */
export async function prepareProduct() {
  const folder = await mkdtemp(join(tmpdir(), "udns-browser-"));
  const binary = join(folder, "udns-server");
  const remove = () => rm(folder, { recursive: true, force: true });
  try {
    await run("go", ["build", "-o", binary, "../cmd/udns-server"]);
  } catch (error) {
    await remove();
    throw error;
  }
  return { start: () => startProduct(folder, binary), remove };
}

/** Starts a server without data. `restart` gives it other variables, and keeps its data. */
async function startProduct(folder, binary) {
  const data = await mkdtemp(join(folder, "data-"));
  const address = `127.0.0.1:${await freePort()}`;
  const settings = {
    UDNS_DATA_DIR: data,
    UDNS_HTTP_LISTEN: address,
    UDNS_DNS_LISTEN: "",
    UDNS_HTTPS_LISTEN: "",
    UDNS_SYNC_LISTEN: "",
    UDNS_METRICS_LISTEN: "",
    UDNS_SERVER_NAME: "ns1",
    UDNS_SYNC_NEW_GROUP: "true",
    UDNS_ADMIN_USERNAME: first.username,
    UDNS_ADMIN_PASSWORD: first.password,
  };
  let server = await startBinary(binary, settings);
  const page = await startServer(["-api", `http://${address}`]).catch(async (error) => {
    await server.stop();
    throw error;
  });
  return {
    url: page.url,
    restart: async (more) => {
      await server.stop();
      server = await startBinary(binary, { ...settings, ...more });
    },
    stop: async () => {
      page.stop();
      await server.stop();
    },
  };
}

/** Starts the binary and waits until it answers. */
async function startBinary(binary, settings) {
  // Nothing of the variables of who runs the test: they may have a server of their own.
  const env = { PATH: process.env.PATH, HOME: process.env.HOME, ...settings };
  const child = spawn(binary, ["serve"], { env, stdio: ["ignore", "pipe", "pipe"] });
  const log = [];
  const exited = new Promise((resolve) => child.once("exit", resolve));
  const started = new Promise((resolve) => {
    for (const stream of [child.stdout, child.stderr]) {
      createInterface({ input: stream }).on("line", (line) => {
        log.push(line);
        if (line.includes('"msg":"started"')) resolve(true);
      });
    }
  });
  if ((await Promise.race([started, exited.then(() => false)])) !== true) {
    throw new Error(`udns-server does not start:\n${log.join("\n")}`);
  }
  return {
    stop: async () => {
      child.kill("SIGTERM");
      await exited;
    },
  };
}
