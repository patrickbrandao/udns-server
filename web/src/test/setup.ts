import { cleanup, configure } from "@testing-library/react";
import { afterEach, beforeEach, expect, vi } from "vitest";
import { setExpectedAccount } from "../api/client";
import { setTransport } from "../api/transport";
import { simulatedTransport, simulation } from "../mock/server";
import { ALLOWED_UI_PREFERENCE_KEYS } from "../ui/preferences";
import { checked, takeViolations } from "./contract";

/*
 * How long findBy and waitFor wait before they fail, in steps that this process had the time to
 * take, and not by the clock. On a busy machine a process may stop for half a minute in the middle
 * of a wait: by the clock, that is a failure of a test with nothing wrong in it, or a limit so long
 * that a real one takes more than a minute to show.
 *
 * Measured with a load average of 33: the longest wait of all the tests took 6 steps, and 14 with
 * this process held back by the system (`taskpolicy -b` of macOS), where one took 33 seconds by the
 * clock. A step is never shorter than `step`, so a wait that fails takes 6 seconds alone on the
 * machine. With the load between 26 and 91, tests that failed took 6.5 to 11.4 seconds, and one took
 * 74 with the limit of a minute by the clock.
 */
const step = 50;
const steps = 120;
configure({ asyncUtilTimeout: step * steps });

globalThis.setTimeout = new Proxy(globalThis.setTimeout, {
  apply(target, self, args: Parameters<typeof setTimeout>) {
    const [run, wait] = args;
    // Only the limit of the testing library: no page waits exactly this long.
    if (wait !== step * steps) return Reflect.apply(target, self, args) as unknown;
    let left = steps;
    const timer = setInterval(() => {
      left--;
      if (left > 0) return;
      clearInterval(timer);
      run();
    }, step);
    return timer;
  },
});

// jsdom lays nothing out, so there is no size to observe.
vi.stubGlobal(
  "ResizeObserver",
  class {
    observe = () => undefined;
    unobserve = () => undefined;
    disconnect = () => undefined;
  },
);

// The tests run with the simulated data, as src/simulated.tsx does.
setTransport(checked(simulatedTransport));

beforeEach(() => {
  // jsdom leaves isSecureContext false on its default address, whereas localhost is secure in browsers.
  if (typeof window !== "undefined") {
    Object.defineProperty(window, "isSecureContext", { value: true, configurable: true });
  }
  setExpectedAccount(undefined);
  simulation.reset({ latency: 0 });
});

afterEach(() => {
  cleanup();
  vi.unstubAllEnvs();
  // Only allowlisted UI display preferences may touch localStorage; no API data or tokens stay
  // in the browser (specs/011, specs/024).
  if (typeof document !== "undefined") {
    const kept = {
      local: Object.keys(localStorage).filter((k) => !ALLOWED_UI_PREFERENCE_KEYS.has(k)),
      session: Object.keys(sessionStorage),
      cookie: document.cookie,
    };
    localStorage.clear();
    sessionStorage.clear();
    expect(kept).toEqual({ local: [], session: [], cookie: "" });
  }
  // Every answer of the simulated API, and every request that it accepts, follows the contract.
  expect(takeViolations()).toEqual([]);
});
