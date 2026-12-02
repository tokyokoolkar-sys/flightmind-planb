import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { DesktopApp, DesktopScreen } from "./DesktopApp";
import type { DesktopApi } from "./tauriApi";

/** A method that throws when called. Rendering the app must not call any method. */
function refuse(name: string): () => never {
  return () => {
    throw new Error(`${name} was called while rendering`);
  };
}

const throwingApi: DesktopApi = {
  run: refuse("run"),
  aircraft: refuse("aircraft"),
  track: refuse("track"),
  record: refuse("record"),
  ask: refuse("ask"),
  currentOrStartupRun: refuse("currentOrStartupRun"),
  chooseRun: refuse("chooseRun"),
};

describe("DesktopScreen markup", () => {
  it("offers Choose run folder with a button for none, and shows the message with role alert for error", () => {
    const none = renderToStaticMarkup(<DesktopScreen state={{ status: "none" }} onChoose={() => undefined} />);
    expect(none).toContain("Choose run folder");
    expect(none).toContain("<button");

    const failed = renderToStaticMarkup(
      <DesktopScreen state={{ status: "error", message: "no run.json in the folder" }} onChoose={() => undefined} />,
    );
    expect(failed).toContain("no run.json in the folder");
    expect(failed).toContain('role="alert"');
  });

  it("shows Opening the run with no button while opening, and DesktopApp still shows it on first render", () => {
    const opening = renderToStaticMarkup(<DesktopScreen state={{ status: "opening" }} onChoose={() => undefined} />);
    expect(opening).toContain("Opening the run");
    expect(opening).not.toContain("<button");

    // The effect that calls the API does not run during renderToStaticMarkup, so no method is called.
    const app = renderToStaticMarkup(<DesktopApp api={throwingApi} />);
    expect(app).toContain("Opening the run");
  });
});
