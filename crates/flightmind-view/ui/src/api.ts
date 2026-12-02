// Types follow the JSON that crates/flightmind-view/src/server.rs returns. They are written by hand.

/** The header that carries the session token on every /api request. */
export const TOKEN_HEADER = "X-Flightmind-Token";

export interface RunSummary {
  recording: string;
  ok_records: number;
  aircraft_count: number;
  /** [min lon, min lat, max lon, max lat], or null when the run has no points. */
  bbox: [number, number, number, number] | null;
  budget_reached_at_frame: number | null;
  duplicate_refs: number;
  key_present: boolean;
  tagged_aircraft: number;
  tag_records_unlisted: number;
}

export type TagId = "squawk_7500" | "squawk_7600" | "squawk_7700";

export interface AircraftTag {
  tag: TagId;
  code: string;
  label: string;
  meaning: string;
  records: number;
  first_raw_ref: string;
  first_tod: number | null;
  last_raw_ref: string;
  last_tod: number | null;
}

export interface AircraftSummary {
  icao24: string;
  callsign: string | null;
  points: number;
  first_tod: number | null;
  last_tod: number | null;
  min_alt_ft: number | null;
  max_alt_ft: number | null;
  tags: AircraftTag[];
}

export interface TrackPoint {
  tod_s: number | null;
  lat: number;
  lon: number;
  alt_ft: number | null;
  raw_ref: string;
}

export interface Track {
  icao24: string;
  callsign: string | null;
  points: TrackPoint[];
  /** Number of points before thinning. Equal to points.length when nothing was dropped. */
  thinned_from: number;
}

/** One CAT021 envelope. Its shape is read defensively in RecordDialog. */
export type Envelope = Record<string, unknown>;

export interface RecordResponse {
  raw_ref: string;
  envelope: Envelope;
}

/** The reply to a question. `answer_md` is plain text, one claim per line. `error` is set only when status is "error". */
export interface AskReply {
  status: "ok" | "not_enough_evidence" | "error";
  answer_md: string;
  citations: string[];
  error: string | null;
}

/** An HTTP error from the server. `message` is the server's `error` text when it gives one. */
export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

/**
 * The session token from a page URL such as `/?t=abc`, or null when it is missing or empty.
 */
export function readToken(search: string): string | null {
  const token = new URLSearchParams(search).get("t");
  return token === null || token === "" ? null : token;
}

/** The error text of a failed reply: the JSON `error` field, or the HTTP status text. */
async function errorMessage(response: Response): Promise<string> {
  const fallback = response.statusText || `HTTP ${response.status}`;
  try {
    const body: unknown = await response.json();
    if (typeof body === "object" && body !== null && "error" in body && typeof body.error === "string") {
      return body.error;
    }
    return fallback;
  } catch {
    return fallback;
  }
}

/** The text to show for a caught value. */
export function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export type Fetcher = (input: string, init?: RequestInit) => Promise<Response>;

/** The calls the page makes. Every call sends the session token. */
export function createApi(token: string, fetcher: Fetcher = (input, init) => fetch(input, init)) {
  async function get<T>(path: string): Promise<T> {
    const response = await fetcher(path, { headers: { [TOKEN_HEADER]: token } });
    if (!response.ok) {
      throw new ApiError(response.status, await errorMessage(response));
    }
    // The server's JSON matches the interfaces above. The page trusts that contract.
    return (await response.json()) as T;
  }

  /** Sends one question. The server holds the API key; the page sends only the text and the aircraft. */
  async function ask(question: string, icao24: string | null): Promise<AskReply> {
    const response = await fetcher("/api/ask", {
      method: "POST",
      headers: { [TOKEN_HEADER]: token, "Content-Type": "application/json" },
      body: JSON.stringify({ question, icao24 }),
    });
    if (!response.ok) {
      throw new ApiError(response.status, await errorMessage(response));
    }
    return (await response.json()) as AskReply;
  }

  return {
    run: () => get<RunSummary>("/api/run"),
    aircraft: () => get<AircraftSummary[]>("/api/aircraft"),
    track: (icao24: string) => get<Track>(`/api/track?icao24=${encodeURIComponent(icao24)}`),
    record: (rawRef: string) => get<RecordResponse>(`/api/record?raw_ref=${encodeURIComponent(rawRef)}`),
    ask,
  };
}

export type Api = ReturnType<typeof createApi>;
