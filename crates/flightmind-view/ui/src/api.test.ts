import { describe, expect, it } from "vitest";
import { ApiError, createApi, readToken, TOKEN_HEADER, type Fetcher } from "./api";

/** A fetcher that records each call and answers with the given body and status. */
function fakeFetch(status: number, body: unknown) {
  const calls: { input: string; headers: unknown }[] = [];
  const fetcher: Fetcher = async (input, init) => {
    calls.push({ input, headers: init?.headers });
    return new Response(JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json" },
    });
  };
  return { fetcher, calls };
}

describe("readToken", () => {
  it("reads the t parameter", () => {
    expect(readToken("?t=abc123")).toBe("abc123");
  });

  it("returns null when t is missing", () => {
    expect(readToken("")).toBeNull();
    expect(readToken("?x=1")).toBeNull();
  });

  it("returns null when t is empty", () => {
    expect(readToken("?t=")).toBeNull();
  });
});

describe("createApi", () => {
  it("sends the token header on every call", async () => {
    const { fetcher, calls } = fakeFetch(200, []);
    await createApi("tok", fetcher).aircraft();
    expect(calls[0].input).toBe("/api/aircraft");
    expect(calls[0].headers).toEqual({ [TOKEN_HEADER]: "tok" });
  });

  it("encodes the raw_ref in the record query", async () => {
    const { fetcher, calls } = fakeFetch(200, { raw_ref: "a:1.2.3", envelope: {} });
    await createApi("tok", fetcher).record("a:1.2.3");
    expect(calls[0].input).toBe("/api/record?raw_ref=a%3A1.2.3");
  });

  it("encodes the icao24 in the track query", async () => {
    const { fetcher, calls } = fakeFetch(200, { icao24: "4840d6", callsign: null, points: [], thinned_from: 0 });
    await createApi("tok", fetcher).track("4840d6");
    expect(calls[0].input).toBe("/api/track?icao24=4840d6");
  });

  it("throws an ApiError with the server's error text", async () => {
    const { fetcher } = fakeFetch(404, { error: "no such aircraft in this run" });
    const error = await createApi("tok", fetcher)
      .track("000000")
      .catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect(error).toMatchObject({ status: 404, message: "no such aircraft in this run" });
  });
});
