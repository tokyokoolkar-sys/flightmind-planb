import { describe, expect, it } from "vitest";
import { formatTimeOfDay, formatTimeOfDayMillis } from "./time";

describe("formatTimeOfDay", () => {
  it("shows a dash for null", () => {
    expect(formatTimeOfDay(null)).toBe("-");
  });

  it("shows a dash for a non-finite value", () => {
    expect(formatTimeOfDay(Number.NaN)).toBe("-");
  });

  it("pads midnight to 00:00:00", () => {
    expect(formatTimeOfDay(0)).toBe("00:00:00");
  });

  it("formats hours, minutes and seconds", () => {
    expect(formatTimeOfDay(3723)).toBe("01:02:03");
  });

  it("drops the fraction of a second", () => {
    expect(formatTimeOfDay(45296.9)).toBe("12:34:56");
  });
});

describe("formatTimeOfDayMillis", () => {
  it("shows a dash for null", () => {
    expect(formatTimeOfDayMillis(null)).toBe("-");
  });

  it("keeps three decimal places", () => {
    expect(formatTimeOfDayMillis(45296.5)).toBe("12:34:56.500");
  });

  it("carries a rounding up into the seconds", () => {
    expect(formatTimeOfDayMillis(0.9996)).toBe("00:00:01.000");
  });

  it("shows whole seconds with three zeros", () => {
    expect(formatTimeOfDayMillis(7)).toBe("00:00:07.000");
  });
});
