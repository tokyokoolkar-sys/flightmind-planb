import { invoke as coreInvoke } from "@tauri-apps/api/core";
import {
  ApiError,
  type AircraftSummary,
  type Api,
  type AskReply,
  type RecordResponse,
  type RunSummary,
  type Track,
} from "./api";

/** Calls a Tauri command by name. The default is `invoke` from @tauri-apps/api/core. */
export type Invoker = (command: string, args?: Record<string, unknown>) => Promise<unknown>;

/** The calls the page makes, plus the two that open and choose a run folder. */
export interface DesktopApi extends Api {
  /** The run the app opened at startup, or null when there is none. */
  currentOrStartupRun(): Promise<RunSummary | null>;
  /** Opens a folder picker. Null means the user cancelled. */
  chooseRun(): Promise<RunSummary | null>;
}

/** The API for the desktop window. Each call is a Tauri command. Every rejection becomes an ApiError. */
export function createTauriApi(invoke: Invoker = (command, args) => coreInvoke(command, args)): DesktopApi {
  async function call<T>(command: string, args?: Record<string, unknown>): Promise<T> {
    try {
      // A command without arguments is called with no second argument.
      const value = args === undefined ? await invoke(command) : await invoke(command, args);
      return value as T;
    } catch (rejection) {
      throw toApiError(rejection);
    }
  }
  return {
    run: () => call<RunSummary>("run_summary"),
    aircraft: () => call<AircraftSummary[]>("aircraft"),
    track: (icao24: string) => call<Track>("track", { icao24 }),
    record: (rawRef: string) => call<RecordResponse>("record", { rawRef }),
    ask: (question: string, icao24: string | null) => call<AskReply>("ask", { question, icao24 }),
    currentOrStartupRun: () => call<RunSummary | null>("current_or_startup_run"),
    chooseRun: () => call<RunSummary | null>("choose_run"),
  };
}

/** Turns a value thrown by invoke into an ApiError. Objects with a numeric status keep it; anything else gets status 0. */
export function toApiError(rejection: unknown): ApiError {
  if (
    typeof rejection === "object" &&
    rejection !== null &&
    "status" in rejection &&
    typeof rejection.status === "number" &&
    "message" in rejection &&
    typeof rejection.message === "string"
  ) {
    return new ApiError(rejection.status, rejection.message);
  }
  if (typeof rejection === "string") {
    return new ApiError(0, rejection);
  }
  return new ApiError(0, String(rejection));
}
