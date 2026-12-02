import type { AircraftSummary } from "./api";
import { formatTimeOfDay } from "./time";

interface Props {
  /** Every aircraft in the run. */
  aircraft: AircraftSummary[];
  /** The aircraft that pass the text filter, in the same order. */
  visible: AircraftSummary[];
  filter: string;
  onFilterChange: (value: string) => void;
  selectedIcao24: string | null;
  onSelect: (icao24: string) => void;
}

export function AircraftList({ aircraft, visible, filter, onFilterChange, selectedIcao24, onSelect }: Props) {
  return (
    <div className="list">
      <input
        type="search"
        className="filter"
        aria-label="Filter aircraft"
        placeholder="Filter by callsign or ICAO24"
        value={filter}
        onChange={(event) => onFilterChange(event.target.value)}
      />
      <p className="list-count">
        {visible.length} of {aircraft.length} aircraft
      </p>
      {aircraft.length === 0 && <p className="side-note">No aircraft in this run.</p>}
      {aircraft.length > 0 && visible.length === 0 && <p className="side-note">No aircraft match this filter.</p>}
      <ul className="rows">
        {visible.map((plane) => {
          const hasCallsign = plane.callsign !== null && plane.callsign.trim() !== "";
          return (
            <li key={plane.icao24}>
              <button
                type="button"
                className={plane.icao24 === selectedIcao24 ? "row row-selected" : "row"}
                aria-pressed={plane.icao24 === selectedIcao24}
                onClick={() => onSelect(plane.icao24)}
              >
                <span className="row-head">
                  <span className={hasCallsign ? "callsign" : "callsign callsign-missing"}>
                    {hasCallsign ? plane.callsign : "No callsign"}
                  </span>
                  <span className="icao">{plane.icao24.toUpperCase()}</span>
                </span>
                <span className="row-meta">
                  {formatTimeOfDay(plane.first_tod)} to {formatTimeOfDay(plane.last_tod)}
                  {" · "}
                  {plane.points} {plane.points === 1 ? "point" : "points"}
                </span>
              </button>
            </li>
          );
        })}
      </ul>
    </div>
  );
}
