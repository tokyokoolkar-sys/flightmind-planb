import type { TagId } from "./api";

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

/** The order in which the tag filter lists the tags. */
const TAG_ORDER: readonly TagId[] = ["squawk_7500", "squawk_7600", "squawk_7700"];

/**
 * The aircraft that carry at least one selected tag, in their original order. An empty
 * selection keeps every aircraft.
 */
export function filterByTags<T extends { tags: { tag: TagId }[] }>(aircraft: T[], selected: ReadonlySet<TagId>): T[] {
  return aircraft.filter((item) => selected.size === 0 || item.tags.some((tag) => selected.has(tag.tag)));
}

export interface TagTotal {
  tag: TagId;
  label: string;
  aircraft: number;
}

/**
 * One entry per tag that at least one aircraft carries, in the order of TAG_ORDER. The label
 * is taken from the first aircraft that carries the tag. Each aircraft counts once per tag.
 */
export function tagTotals(aircraft: { tags: { tag: TagId; label: string }[] }[]): TagTotal[] {
  const totals: TagTotal[] = [];
  for (const tag of TAG_ORDER) {
    // slice(0, 1) counts an aircraft once per tag even if the server repeats a tag.
    const carriers = aircraft.flatMap((item) => item.tags.filter((entry) => entry.tag === tag).slice(0, 1));
    const first = carriers[0];
    if (first === undefined) continue;
    totals.push({ tag, label: first.label, aircraft: carriers.length });
  }
  return totals;
}
