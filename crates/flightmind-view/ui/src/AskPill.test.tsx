import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { AskPill } from "./AskPill";
import type { Api } from "./api";

/** An Api whose calls throw. Rendering the pill must not make any call. */
const unusedApi: Api = {
  run: () => {
    throw new Error("run was called while rendering");
  },
  aircraft: () => {
    throw new Error("aircraft was called while rendering");
  },
  track: () => {
    throw new Error("track was called while rendering");
  },
  record: () => {
    throw new Error("record was called while rendering");
  },
  ask: () => {
    throw new Error("ask was called while rendering");
  },
};

function render(selected: { icao24: string; callsign: string | null } | null): string {
  return renderToStaticMarkup(
    <AskPill active={false} selected={selected} api={unusedApi} onOpenRecord={() => undefined} />,
  );
}

describe("AskPill markup", () => {
  it("gives the send button the accessible name Send", () => {
    expect(render(null)).toContain('aria-label="Send"');
  });

  it("draws the send icon with exactly one mask", () => {
    expect(render(null).split("<mask").length - 1).toBe(1);
  });

  it("has no plus sign, and no model or effort label", () => {
    const html = render(null).toLowerCase();
    expect(html).not.toContain("+");
    expect(html).not.toContain("model");
    expect(html).not.toContain("effort");
  });

  it("asks about this recording when no aircraft is selected", () => {
    expect(render(null)).toContain('placeholder="Ask about this recording"');
  });

  it("names the callsign of the selected aircraft", () => {
    expect(render({ icao24: "4840d6", callsign: "KLM1023" })).toContain('placeholder="Ask about KLM1023"');
  });

  it("names the ICAO24 when the selected aircraft has no callsign", () => {
    expect(render({ icao24: "4840d6", callsign: null })).toContain('placeholder="Ask about 4840d6"');
  });
});
