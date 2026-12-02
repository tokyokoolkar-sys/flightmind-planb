import { describe, expect, it } from "vitest";
import { ApiError } from "./api";
import { createTauriApi, toApiError, type Invoker } from "./tauriApi";

interface Recorded {
  command: string;
  argCount: number;
  args: unknown;
}

/** A fake invoker. It records each call and resolves with `value`, or rejects with `reject` when that is given. */
function fakeInvoker(outcome: { value: unknown } | { reject: unknown }) {
  const calls: Recorded[] = [];
  const invoke: Invoker = (command, ...rest) => {
    calls.push({ command, argCount: rest.length, args: rest[0] });
    return "reject" in outcome ? Promise.reject(outcome.reject) : Promise.resolve(outcome.value);
  };
  return { invoke, calls };
}

describe("createTauriApi command table", () => {
  it("run() calls run_summary with no arguments", async () => {
    const { invoke, calls } = fakeInvoker({ value: {} });
    await createTauriApi(invoke).run();
    expect(calls).toEqual([{ command: "run_summary", argCount: 0, args: undefined }]);
  });

  it("aircraft() calls aircraft with no arguments", async () => {
    const { invoke, calls } = fakeInvoker({ value: [] });
    await createTauriApi(invoke).aircraft();
    expect(calls).toEqual([{ command: "aircraft", argCount: 0, args: undefined }]);
  });

  it("track(icao24) calls track with { icao24 }", async () => {
    const { invoke, calls } = fakeInvoker({ value: {} });
    await createTauriApi(invoke).track("4840d6");
    expect(calls).toEqual([{ command: "track", argCount: 1, args: { icao24: "4840d6" } }]);
  });

  it("record(rawRef) calls record with { rawRef }", async () => {
    const { invoke, calls } = fakeInvoker({ value: {} });
    await createTauriApi(invoke).record("file1:42");
    expect(calls).toEqual([{ command: "record", argCount: 1, args: { rawRef: "file1:42" } }]);
  });

  it("ask(question, icao24) calls ask with { question, icao24 }", async () => {
    const { invoke, calls } = fakeInvoker({ value: {} });
    await createTauriApi(invoke).ask("Any holds?", "4840d6");
    expect(calls).toEqual([{ command: "ask", argCount: 1, args: { question: "Any holds?", icao24: "4840d6" } }]);
  });

  it("currentOrStartupRun() calls current_or_startup_run with no arguments", async () => {
    const { invoke, calls } = fakeInvoker({ value: null });
    await createTauriApi(invoke).currentOrStartupRun();
    expect(calls).toEqual([{ command: "current_or_startup_run", argCount: 0, args: undefined }]);
  });

  it("chooseRun() calls choose_run with no arguments", async () => {
    const { invoke, calls } = fakeInvoker({ value: null });
    await createTauriApi(invoke).chooseRun();
    expect(calls).toEqual([{ command: "choose_run", argCount: 0, args: undefined }]);
  });
});

describe("toApiError", () => {
  it("keeps the status and message of a { status, message } rejection", async () => {
    const { invoke } = fakeInvoker({ reject: { status: 404, message: "no such track" } });
    const error = await createTauriApi(invoke)
      .track("4840d6")
      .catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(ApiError);
    expect(error).toMatchObject({ status: 404, message: "no such track" });
  });

  it("turns a string rejection into an ApiError with status 0", async () => {
    const { invoke } = fakeInvoker({ reject: "run folder is locked" });
    const error = await createTauriApi(invoke)
      .run()
      .catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(ApiError);
    expect(error).toMatchObject({ status: 0, message: "run folder is locked" });
    expect(toApiError("x")).toMatchObject({ status: 0, message: "x" });
  });
});
