import { afterEach, describe, expect, it, vi } from "vitest";
import { endOfDay, expiryError } from "./expiry";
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

  it("ends an expiry date at the end of the day and validates 4-digit years (1000..9999)", () => {
    vi.stubEnv("TZ", "America/Sao_Paulo");
    expect(endOfDay("2026-03-04")).toBe("2026-03-05T02:59:59.000Z");
    expect(endOfDay("")).toBeNull();
    expect(expiryError("")).toBeUndefined();
    expect(expiryError("1000-01-01")).toBeUndefined();
    expect(expiryError("9999-12-30")).toBeUndefined();
    for (const invalid of ["0999-12-31", "10000-01-01", "2026-02-30", "9999-12-31", "not-a-date"]) {
      expect(expiryError(invalid)).toBeDefined();
      expect(() => endOfDay(invalid)).toThrow(RangeError);
    }
  });
});
