import { useEffect, useRef, useState } from "react";
import { messageOf, type Api, type Envelope } from "./api";
import { formatTimeOfDayMillis } from "./time";

type RecordState =
  | { status: "loading" }
  | { status: "error"; message: string }
  | { status: "ready"; envelope: Envelope };

interface Props {
  api: Api;
  rawRef: string;
  onClose: () => void;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** The value under `key`, or undefined when the parent is not an object or lacks the key. */
function child(parent: unknown, key: string): unknown {
  return isRecord(parent) ? parent[key] : undefined;
}

/** An item's decoded value, or its raw number when the decoder left the value empty. */
function itemValue(items: unknown, code: string): unknown {
  const item = child(items, code);
  const value = child(item, "value");
  return value === null || value === undefined ? child(item, "raw") : value;
}

/** A value for display. Null, empty and missing values show as a dash. */
function show(value: unknown): string {
  if (value === null || value === undefined) return "-";
  if (typeof value === "string") return value.trim() === "" ? "-" : value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return JSON.stringify(value);
}

/** The 24-bit ICAO address. A text value is shown as it is; a number is written as six hex digits. */
function icao24Text(items: unknown): string {
  const item = child(items, "I080");
  const value = child(item, "value");
  if (typeof value === "string" && value.trim() !== "") return value.trim().toUpperCase();
  const raw = child(item, "raw");
  if (typeof raw === "number") return raw.toString(16).toUpperCase().padStart(6, "0");
  return "-";
}

/** The position from I131 or I130, as latitude and longitude with their units. */
function positionText(items: unknown): string {
  const item = child(items, "I131") ?? child(items, "I130");
  const lat = child(item, "LAT");
  const lon = child(item, "LON");
  if (lat === undefined || lon === undefined) return "-";
  return `${show(child(lat, "value"))} ${show(child(lat, "unit"))}, ${show(child(lon, "value"))} ${show(child(lon, "unit"))}`;
}

/** Each row of the record dialog: a label and the text to show. */
function summaryRows(envelope: Envelope): { label: string; value: string }[] {
  const asterix = child(envelope, "asterix");
  const items = child(asterix, "items");
  const todSeconds = child(asterix, "tod_seconds");
  const flightLevel = itemValue(items, "I145");
  return [
    {
      label: "Time",
      value: formatTimeOfDayMillis(typeof todSeconds === "number" ? todSeconds : null),
    },
    { label: "Status", value: show(child(child(envelope, "health"), "status")) },
    { label: "ICAO24 (I080)", value: icao24Text(items) },
    { label: "Callsign (I170)", value: show(child(child(items, "I170"), "value")) },
    { label: "Position (I131 or I130)", value: positionText(items) },
    { label: "Flight level (I145)", value: flightLevel === undefined || flightLevel === null ? "-" : `FL ${show(flightLevel)}` },
    { label: "Squawk (I070)", value: show(itemValue(items, "I070")) },
  ];
}

export function RecordDialog({ api, rawRef, onClose }: Props) {
  const [state, setState] = useState<RecordState>({ status: "loading" });
  const dialog = useRef<HTMLDivElement>(null);

  useEffect(() => {
    let current = true;
    api
      .record(rawRef)
      .then((response) => {
        if (current) setState({ status: "ready", envelope: response.envelope });
      })
      .catch((error: unknown) => {
        if (current) setState({ status: "error", message: messageOf(error) });
      });
    return () => {
      current = false;
    };
  }, [api, rawRef]);

  useEffect(() => {
    dialog.current?.focus();
  }, []);

  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") onClose();
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  return (
    <div
      className="backdrop"
      onClick={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div className="dialog" role="dialog" aria-modal="true" aria-labelledby="record-title" tabIndex={-1} ref={dialog}>
        <div className="dialog-head">
          <h2 id="record-title">Record</h2>
          <button type="button" className="close" aria-label="Close" onClick={onClose}>
            ×
          </button>
        </div>
        <p className="raw-ref">rec {rawRef}</p>

        {state.status === "loading" && <p className="side-note">Loading record...</p>}
        {state.status === "error" && (
          <p className="side-note banner-error" role="alert">
            Could not load the record: {state.message}
          </p>
        )}
        {state.status === "ready" && <RecordBody envelope={state.envelope} />}
      </div>
    </div>
  );
}

function RecordBody({ envelope }: { envelope: Envelope }) {
  const rows = summaryRows(envelope);
  return (
    <>
      <dl className="record-rows">
        {rows.map((row) => (
          <div key={row.label}>
            <dt>{row.label}</dt>
            <dd>{row.value}</dd>
          </div>
        ))}
      </dl>
      <h3>Raw hex</h3>
      <pre className="raw-hex">{show(envelope.raw_hex)}</pre>
      <h3>Envelope</h3>
      <pre className="envelope">{JSON.stringify(envelope, null, 2)}</pre>
    </>
  );
}
