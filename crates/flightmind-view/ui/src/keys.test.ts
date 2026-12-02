import { describe, expect, it } from "vitest";
import { isAskShortcut, type ShortcutKey } from "./keys";

const SPACE: ShortcutKey = { ctrlKey: false, metaKey: false, altKey: false, code: "Space" };

describe("isAskShortcut", () => {
  it("is true for Ctrl+Space", () => {
    expect(isAskShortcut({ ...SPACE, ctrlKey: true })).toBe(true);
  });

  it("is false for Space alone", () => {
    expect(isAskShortcut(SPACE)).toBe(false);
  });

  it("is false for Ctrl+Enter", () => {
    expect(isAskShortcut({ ...SPACE, ctrlKey: true, code: "Enter" })).toBe(false);
  });

  it("is false when Alt or Meta is held with Ctrl+Space", () => {
    expect(isAskShortcut({ ...SPACE, ctrlKey: true, altKey: true })).toBe(false);
    expect(isAskShortcut({ ...SPACE, ctrlKey: true, metaKey: true })).toBe(false);
  });
});
