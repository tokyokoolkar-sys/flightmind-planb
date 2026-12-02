import { isValidElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { AircraftSummary, AircraftTag, TagId } from "./api";
import { AircraftList } from "./AircraftList";
import { tagTotals } from "./filter";

const SQUAWK_7700: AircraftTag = {
  tag: "squawk_7700",
  code: "7700",
  label: "Emergency squawk 7700",
  meaning: "emergency",
  records: 2,
  first_raw_ref: "rec:10",
  first_tod: 3600,
  last_raw_ref: "rec:12",
  last_tod: 3660,
};

function aircraft(icao24: string, tags: AircraftTag[]): AircraftSummary {
  return {
    icao24,
    callsign: "KLM1023",
    points: 1,
    first_tod: 3600,
    last_tod: 3660,
    min_alt_ft: null,
    max_alt_ft: null,
    tags,
  };
}

/** Props for a list where the given aircraft are all visible and the tag filter has the given totals. */
function listProps(items: AircraftSummary[]) {
  return {
    aircraft: items,
    visible: items,
    filter: "",
    onFilterChange: () => undefined,
    totals: tagTotals(items),
    selectedTags: new Set<TagId>(),
    onToggleTag: () => undefined,
    selectedIcao24: null,
    onSelect: () => undefined,
  };
}

interface ButtonProps {
  className?: string;
  onClick?: () => void;
  children?: ReactNode;
}

/** Every element with className "tag-toggle" in a React tree, in document order. */
function findTagToggles(node: ReactNode, found: { onClick?: () => void }[] = []): { onClick?: () => void }[] {
  if (Array.isArray(node)) {
    for (const child of node) findTagToggles(child, found);
    return found;
  }
  if (!isValidElement<ButtonProps>(node)) return found;
  if (node.props.className === "tag-toggle") found.push(node.props);
  return findTagToggles(node.props.children, found);
}

describe("AircraftList tag chips", () => {
  it("shows an Emergency squawk 7700 chip with the record count on a tagged row", () => {
    const markup = renderToStaticMarkup(<AircraftList {...listProps([aircraft("4840d6", [SQUAWK_7700])])} />);
    expect(markup).toContain("Emergency squawk 7700 · 2 records");
    expect(markup).toContain('class="tag-chip"');
  });
});

describe("AircraftList tag filter", () => {
  it("shows no tag filter when no aircraft is tagged", () => {
    const markup = renderToStaticMarkup(<AircraftList {...listProps([aircraft("3c6444", [])])} />);
    expect(markup).not.toContain("Filter by tag");
    expect(markup).not.toContain("tag-toggle");
  });

  it("calls onToggleTag with the tag id when a tag toggle is clicked", () => {
    const toggled: TagId[] = [];
    const props = {
      ...listProps([aircraft("4840d6", [SQUAWK_7700])]),
      onToggleTag: (tag: TagId) => {
        toggled.push(tag);
      },
    };
    // The list has no hooks, so calling it as a function gives the element tree that the button sits in.
    const toggles = findTagToggles(AircraftList(props).props.children);
    expect(toggles).toHaveLength(1);
    toggles[0]?.onClick?.();
    expect(toggled).toEqual(["squawk_7700"]);
  });
});
