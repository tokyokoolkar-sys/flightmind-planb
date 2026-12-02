/** The parts of an aircraft that the text filter looks at. */
export interface Identifiable {
  icao24: string;
  callsign: string | null;
}

/**
 * True when the query is empty, or when it appears in the callsign or the ICAO24. Case and
 * surrounding spaces in the query do not matter.
 */
export function matchesAircraft(aircraft: Identifiable, query: string): boolean {
  const needle = query.trim().toLowerCase();
  if (needle === "") return true;
  if (aircraft.icao24.toLowerCase().includes(needle)) return true;
  return (aircraft.callsign ?? "").toLowerCase().includes(needle);
}

/** The aircraft that match the query, in their original order. */
export function filterAircraft<T extends Identifiable>(aircraft: T[], query: string): T[] {
  return aircraft.filter((item) => matchesAircraft(item, query));
}
