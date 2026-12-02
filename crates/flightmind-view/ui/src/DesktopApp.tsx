import { useEffect, useState } from "react";
import { messageOf } from "./api";
import { Viewer } from "./App";
import type { DesktopApi } from "./tauriApi";
/** The start of the desktop window: opening a run, no run yet, a failed open, or a run on screen. */
export type DesktopState =
  | { status: "opening" }
  | { status: "none" }
  | { status: "error"; message: string }
  | { status: "ready" };
interface ScreenProps {
  state: DesktopState;
  onChoose: () => void;
}
/** The start screen. It draws nothing once a run is ready, because the viewer takes over. */
export function DesktopScreen({ state, onChoose }: ScreenProps) {
  if (state.status === "ready") {
    return null;
  }
  if (state.status === "opening") {
    return (
      <p className="notice" role="status">
        Opening the run... A full hour takes about 30 seconds.
      </p>
    );
  }
  return (
    <div className="notice">
      <p>Choose a run folder written by flightmind clean or flightmind extract.</p>
      {state.status === "error" && <p role="alert">Could not open the run: {state.message}</p>}
      <button type="button" onClick={onChoose}>
        Choose run folder
      </button>
    </div>
  );
}
interface Props {
  api: DesktopApi;
}
export function DesktopApp({ api }: Props) {
  const [state, setState] = useState<DesktopState>({ status: "opening" });
  useEffect(() => {
    let current = true;
    api
      .currentOrStartupRun()
      .then((value) => {
        if (current) setState(value === null ? { status: "none" } : { status: "ready" });
      })
      .catch((error: unknown) => {
        if (current) setState({ status: "error", message: messageOf(error) });
      });
    return () => {
      current = false;
    };
  }, [api]);
  function choose() {
    const previous = state;
    setState({ status: "opening" });
    api
      .chooseRun()
      .then((value) => {
        if (value === null) {
          setState(previous);
        } else {
          setState({ status: "ready" });
        }
      })
      .catch((error: unknown) => {
        setState({ status: "error", message: messageOf(error) });
      });
  }
  if (state.status === "ready") {
    return <Viewer api={api} />;
  }
  return <DesktopScreen state={state} onChoose={choose} />;
}
