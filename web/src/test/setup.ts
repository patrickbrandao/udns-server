import { cleanup, configure } from "@testing-library/react";
import { afterEach, beforeEach, vi } from "vitest";
import { simulation } from "../mock/server";

// How long findBy and waitFor wait before they fail. The default, one second, is too short while
// the other checks use every processor: one step of a flow takes almost that long alone. Only what
// fails waits so much.
configure({ asyncUtilTimeout: 60_000 });

// jsdom lays nothing out, so there is no size to observe.
vi.stubGlobal(
  "ResizeObserver",
  class {
    observe = () => undefined;
    unobserve = () => undefined;
    disconnect = () => undefined;
  },
);

beforeEach(() => {
  simulation.reset({ latency: 0 });
});

afterEach(() => {
  cleanup();
  vi.unstubAllEnvs();
});
