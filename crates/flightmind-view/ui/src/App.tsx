import { useEffect, useState } from "react";
import { AircraftList } from "./AircraftList";
import {
  createApi,
  messageOf,
  type Api,
  type AircraftSummary,
  type RunSummary,
  type TagId,
  type Track,
} from "./api";
import { AskPill } from "./AskPill";
import { filterAircraft, filterByTags, tagTotals } from "./filter";
import { MapView } from "./MapView";
import { RecordDialog } from "./RecordDialog";

/** One request to the server: loading, failed, or answered. */
type Load<T> = { status: "loading" } | { status: "error"; message: string } | { status: "ready"; value: T };

/** The track of the selected aircraft. `idle` means nothing is selected. */
type TrackState =
  | { status: "idle" }
  | { status: "loading"; icao24: string }
  | { status: "error"; icao24: string; message: string }
  | { status: "ready"; icao24: string; track: Track };

/** A click on an aircraft row. `seq` changes on every click, so clicking the same row loads again. */
interface TrackRequest {
  icao24: string;
  seq: number;
}

interface Props {
  token: string | null;
}

export function App({ token }: Props) {
  if (token === null) {
    return <p className="notice">Open the link printed by flightmind-view-serve.</p>;
  }
  return <Viewer api={createApi(token)} />;
}

export function Viewer({ api }: { api: Api }) {
  const [run, setRun] = useState<Load<RunSummary>>({ status: "loading" });
  const [aircraft, setAircraft] = useState<Load<AircraftSummary[]>>({ status: "loading" });
  const [filter, setFilter] = useState("");
  const [tagFilter, setTagFilter] = useState<ReadonlySet<TagId>>(new Set());
  const [request, setRequest] = useState<TrackRequest | null>(null);
  const [track, setTrack] = useState<TrackState>({ status: "idle" });
  const [recordRef, setRecordRef] = useState<string | null>(null);
  const [pointerOverMap, setPointerOverMap] = useState(false);

  useEffect(() => {
    let current = true;
    api
      .run()
      .then((value) => {
        if (current) setRun({ status: "ready", value });
      })
      .catch((error: unknown) => {
        if (current) setRun({ status: "error", message: messageOf(error) });
      });
    api
      .aircraft()
      .then((value) => {
        if (current) setAircraft({ status: "ready", value });
      })
      .catch((error: unknown) => {
        if (current) setAircraft({ status: "error", message: messageOf(error) });
      });
    return () => {
      current = false;
    };
  }, [api]);

  useEffect(() => {
    if (request === null) return;
    let current = true;
    const { icao24 } = request;
    setTrack({ status: "loading", icao24 });
    api
      .track(icao24)
      .then((value) => {
        if (current) setTrack({ status: "ready", icao24, track: value });
      })
      .catch((error: unknown) => {
        if (current) setTrack({ status: "error", icao24, message: messageOf(error) });
      });
    return () => {
      current = false;
    };
  }, [api, request]);

  function selectAircraft(icao24: string) {
    setRequest((previous) => ({ icao24, seq: (previous?.seq ?? 0) + 1 }));
  }

  // A new Set on every toggle, so the state changes identity and React re-renders.
  function toggleTag(tag: TagId) {
    setTagFilter((previous) => {
      const next = new Set(previous);
      if (next.has(tag)) next.delete(tag);
      else next.add(tag);
      return next;
    });
  }

  const selectedIcao24 = request?.icao24 ?? null;
  const selectedAircraft =
    aircraft.status === "ready" ? (aircraft.value.find((item) => item.icao24 === selectedIcao24) ?? null) : null;
  const mapTrack = track.status === "ready" ? track.track : null;
  // With nothing selected, the map shows the whole run. The run's bbox is the fallback.
  const overviewBbox = track.status === "idle" && run.status === "ready" ? run.value.bbox : null;

  return (
    <div className="app">
      <header className="topbar">
        <span className="title">FlightMind view</span>
        {run.status === "ready" && <span className="recording">{run.value.recording}</span>}
      </header>

      {run.status === "error" && <p className="banner banner-error" role="alert">Could not load the run: {run.message}</p>}
      {run.status === "ready" && run.value.budget_reached_at_frame !== null && (
        <p className="banner" role="status">
          envelopes.ndjson stops at frame {run.value.budget_reached_at_frame} (byte budget)
        </p>
      )}
      {run.status === "ready" && run.value.tag_records_unlisted > 0 && (
        <p className="banner" role="status">
          {run.value.tag_records_unlisted} emergency squawk records belong to no aircraft in the list (no ICAO24 or no
          position)
        </p>
      )}

      <div className="body">
        <aside className="side">
          {aircraft.status === "loading" && <p className="side-note">Loading aircraft...</p>}
          {aircraft.status === "error" && (
            <p className="side-note banner-error" role="alert">
              Could not load aircraft: {aircraft.message}
            </p>
          )}
          {aircraft.status === "ready" && (
            <AircraftList
              aircraft={aircraft.value}
              visible={filterByTags(filterAircraft(aircraft.value, filter), tagFilter)}
              filter={filter}
              onFilterChange={setFilter}
              totals={tagTotals(aircraft.value)}
              selectedTags={tagFilter}
              onToggleTag={toggleTag}
              selectedIcao24={selectedIcao24}
              onSelect={selectAircraft}
            />
          )}
        </aside>

        <main className="main">
          <div
            className="map-wrap"
            onMouseEnter={() => setPointerOverMap(true)}
            onMouseLeave={() => setPointerOverMap(false)}
          >
            <MapView track={mapTrack} overviewBbox={overviewBbox} onOpenRecord={setRecordRef} />
            <MapNote track={track} />
            <AskPill active={pointerOverMap} selected={selectedAircraft} api={api} onOpenRecord={setRecordRef} />
          </div>
        </main>
      </div>

      {recordRef !== null && (
        <RecordDialog api={api} rawRef={recordRef} onClose={() => setRecordRef(null)} />
      )}
    </div>
  );
}

/** The text over the map: what to do, what is loading, or why the track failed. */
function MapNote({ track }: { track: TrackState }) {
  if (track.status === "idle") {
    return <p className="map-note">Select an aircraft to see its track</p>;
  }
  if (track.status === "loading") {
    return <p className="map-note">Loading track...</p>;
  }
  if (track.status === "error") {
    return (
      <p className="map-note map-note-error" role="alert">
        Could not load the track: {track.message}
      </p>
    );
  }
  if (track.track.points.length === 0) {
    return <p className="map-note">This aircraft has no track points.</p>;
  }
  return null;
}
