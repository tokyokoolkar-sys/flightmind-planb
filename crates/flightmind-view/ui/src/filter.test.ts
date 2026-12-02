import { describe, expect, it } from "vitest";
import { filterAircraft, matchesAircraft } from "./filter";

const ABC123 = { icao24: "4840d6", callsign: "KLM1023" };
const NO_CALLSIGN = { icao24: "3c6444", callsign: null };

describe("matchesAircraft", () => {
  it("matches every aircraft when the query is empty", () => {
    expect(matchesAircraft(ABC123, "")).toBe(true);
    expect(matchesAircraft(NO_CALLSIGN, "   ")).toBe(true);
  });

  it("matches the callsign ignoring case", () => {
    expect(matchesAircraft(ABC123, "klm")).toBe(true);
    expect(matchesAircraft(ABC123, "KLM1023")).toBe(true);
  });

  it("matches the ICAO24 ignoring case", () => {
    expect(matchesAircraft(ABC123, "4840D6")).toBe(true);
    expect(matchesAircraft(ABC123, "840d")).toBe(true);
  });

  it("trims spaces around the query", () => {
    expect(matchesAircraft(ABC123, "  klm  ")).toBe(true);
  });

  it("treats a null callsign as no text to match", () => {
    expect(matchesAircraft(NO_CALLSIGN, "klm")).toBe(false);
    expect(matchesAircraft(NO_CALLSIGN, "3c6")).toBe(true);
  });

  it("rejects text that is in neither field", () => {
    expect(matchesAircraft(ABC123, "ryanair")).toBe(false);
  });
});

describe("filterAircraft", () => {
  it("keeps the original order of the matches", () => {
    const list = [
      { icao24: "aaaaaa", callsign: "BAW1" },
      { icao24: "bbbbbb", callsign: "KLM2" },
      { icao24: "cccccc", callsign: "BAW3" },
    ];
    expect(filterAircraft(list, "baw").map((a) => a.icao24)).toEqual(["aaaaaa", "cccccc"]);
  });

  it("returns an empty list when nothing matches", () => {
    expect(filterAircraft([ABC123, NO_CALLSIGN], "zzz")).toEqual([]);
  });

  it("returns an empty list for an empty input list", () => {
    expect(filterAircraft([], "klm")).toEqual([]);
  });
});
