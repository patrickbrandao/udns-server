import { afterEach, describe, expect, it, vi } from "vitest";
import { endOfDay } from "./expiry";
import { fullTime, localTime, utcTime } from "./time";

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("times", () => {
  const date = new Date("2026-03-05T01:02:03Z");

  it("shows the date in UTC only when it is another day", () => {
    vi.stubEnv("TZ", "America/Sao_Paulo");
    expect(localTime(date)).toBe("2026-03-04 22:02:03");
    expect(utcTime(date)).toBe("2026-03-05 01:02:03 UTC");
    expect(fullTime(date)).toBe("2026-03-04 22:02:03 (2026-03-05 01:02:03 UTC)");
    vi.stubEnv("TZ", "Europe/Berlin");
    expect(localTime(date)).toBe("2026-03-05 02:02:03");
    expect(utcTime(date)).toBe("01:02:03 UTC");
  });

  it("ends an expiry date at the end of the day", () => {
    vi.stubEnv("TZ", "America/Sao_Paulo");
    expect(endOfDay("2026-03-04")).toBe("2026-03-05T02:59:59.000Z");
    expect(endOfDay("")).toBeNull();
  });
});
