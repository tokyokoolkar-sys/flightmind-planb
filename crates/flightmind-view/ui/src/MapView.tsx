import { Map as MapLibre, Popup, ScaleControl, type GeoJSONSource } from "maplibre-gl";
import { useEffect, useRef, useState } from "react";
import type { Track, TrackPoint } from "./api";
import { messageOf } from "./api";
import { formatTimeOfDay } from "./time";

/** The data type that GeoJSONSource.setData accepts. Taken from maplibre-gl so it stays in step. */
type GeoData = Parameters<GeoJSONSource["setData"]>[0];

type Bbox = [number, number, number, number];

interface Props {
  /** The selected aircraft's track, or null while nothing is loaded. */
  track: Track | null;
  /** [min lon, min lat, max lon, max lat] to show when there is no track. */
  overviewBbox: Bbox | null;
  onOpenRecord: (rawRef: string) => void;
}

const EMPTY: GeoData = { type: "FeatureCollection", features: [] };

function lineData(points: TrackPoint[]): GeoData {
  if (points.length < 2) return EMPTY;
  return {
    type: "FeatureCollection",
    features: [
      {
        type: "Feature",
        properties: {},
        geometry: { type: "LineString", coordinates: points.map((point) => [point.lon, point.lat]) },
      },
    ],
  };
}

/** One point feature per track point. `index` points back into the track's points array. */
function pointData(points: TrackPoint[]): GeoData {
  return {
    type: "FeatureCollection",
    features: points.map((point, index) => ({
      type: "Feature",
      properties: { index },
      geometry: { type: "Point", coordinates: [point.lon, point.lat] },
    })),
  };
}

/** The hover card for one track point: time, altitude, and a chip with its raw_ref. */
function hoverCard(point: TrackPoint): HTMLElement {
  const card = document.createElement("div");
  card.className = "hover-card";

  const time = document.createElement("div");
  time.textContent = `Time ${formatTimeOfDay(point.tod_s)}`;

  const altitude = document.createElement("div");
  altitude.textContent = point.alt_ft === null ? "Altitude -" : `Altitude ${Math.round(point.alt_ft)} ft`;

  const chip = document.createElement("span");
  chip.className = "chip";
  chip.textContent = `rec ${point.raw_ref}`;

  card.append(time, altitude, chip);
  return card;
}

/** The bounds of a track, as [[min lon, min lat], [max lon, max lat]]. */
function boundsOf(points: TrackPoint[]): [[number, number], [number, number]] {
  let minLon = Infinity;
  let minLat = Infinity;
  let maxLon = -Infinity;
  let maxLat = -Infinity;
  for (const point of points) {
    minLon = Math.min(minLon, point.lon);
    minLat = Math.min(minLat, point.lat);
    maxLon = Math.max(maxLon, point.lon);
    maxLat = Math.max(maxLat, point.lat);
  }
  return [
    [minLon, minLat],
    [maxLon, maxLat],
  ];
}

export function MapView({ track, overviewBbox, onOpenRecord }: Props) {
  const container = useRef<HTMLDivElement>(null);
  const map = useRef<MapLibre | null>(null);
  // Event handlers read these refs, so they always see the latest points and callback.
  const pointsRef = useRef<TrackPoint[]>([]);
  const openRef = useRef(onOpenRecord);
  const [ready, setReady] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);

  useEffect(() => {
    openRef.current = onOpenRecord;
  }, [onOpenRecord]);

  // Create the map once. The cleanup removes it, so a second mount in development starts clean.
  useEffect(() => {
    const element = container.current;
    if (!element) return;

    let created: MapLibre;
    try {
      created = new MapLibre({
        container: element,
        center: [0, 0],
        zoom: 1,
        style: {
          version: 8,
          sources: {
            osm: {
              type: "raster",
              tiles: ["https://tile.openstreetmap.org/{z}/{x}/{y}.png"],
              tileSize: 256,
              maxzoom: 19,
              attribution: "© OpenStreetMap contributors",
            },
          },
          // Muted grey basemap, so the track stands out. Same values as the team's style.
          layers: [
            {
              id: "osm",
              type: "raster",
              source: "osm",
              paint: {
                "raster-saturation": -1,
                "raster-contrast": -0.35,
                "raster-brightness-min": 0.6,
                "raster-brightness-max": 1,
              },
            },
          ],
        },
      });
    } catch (error: unknown) {
      setFailure(messageOf(error));
      return;
    }
    map.current = created;
    created.addControl(new ScaleControl({ maxWidth: 120, unit: "metric" }), "bottom-right");

    const popup = new Popup({ closeButton: false, closeOnClick: false, offset: 12, maxWidth: "none" });

    created.on("load", () => {
      created.addSource("track-line", { type: "geojson", data: EMPTY });
      created.addLayer({
        id: "track-line",
        type: "line",
        source: "track-line",
        layout: { "line-cap": "round", "line-join": "round" },
        paint: { "line-color": "#1d4ed8", "line-width": 3 },
      });
      created.addSource("track-points", { type: "geojson", data: EMPTY });
      created.addLayer({
        id: "track-points",
        type: "circle",
        source: "track-points",
        paint: {
          "circle-radius": 4,
          "circle-color": "#1d4ed8",
          "circle-stroke-color": "#ffffff",
          "circle-stroke-width": 1,
        },
      });

      created.on("mouseenter", "track-points", () => {
        created.getCanvas().style.cursor = "pointer";
      });
      created.on("mouseleave", "track-points", () => {
        created.getCanvas().style.cursor = "";
        popup.remove();
      });
      created.on("mousemove", "track-points", (event) => {
        const index: unknown = event.features?.[0]?.properties.index;
        if (typeof index !== "number") return;
        const point = pointsRef.current[index];
        if (!point) return;
        popup.setLngLat(event.lngLat).setDOMContent(hoverCard(point)).addTo(created);
      });
      created.on("click", "track-points", (event) => {
        const index: unknown = event.features?.[0]?.properties.index;
        if (typeof index !== "number") return;
        const point = pointsRef.current[index];
        if (point) openRef.current(point.raw_ref);
      });

      setReady(true);
    });

    return () => {
      popup.remove();
      created.remove();
      map.current = null;
      setReady(false);
    };
  }, []);

  // Draw the track, then fit the view to it. With no track, fit to the run's bbox.
  useEffect(() => {
    const current = map.current;
    if (!current || !ready) return;

    const points = track?.points ?? [];
    pointsRef.current = points;
    (current.getSource("track-line") as GeoJSONSource | undefined)?.setData(lineData(points));
    (current.getSource("track-points") as GeoJSONSource | undefined)?.setData(pointData(points));

    if (points.length > 0) {
      current.fitBounds(boundsOf(points), { padding: 48, maxZoom: 14, duration: 0 });
    } else if (overviewBbox !== null) {
      const [minLon, minLat, maxLon, maxLat] = overviewBbox;
      current.fitBounds(
        [
          [minLon, minLat],
          [maxLon, maxLat],
        ],
        { padding: 48, maxZoom: 14, duration: 0 },
      );
    }
  }, [track, overviewBbox, ready]);

  if (failure !== null) {
    return <p className="map-note map-note-error">The map could not start: {failure}</p>;
  }
  return <div ref={container} className="map" />;
}
