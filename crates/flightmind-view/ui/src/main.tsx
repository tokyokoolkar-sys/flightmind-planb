import "maplibre-gl/dist/maplibre-gl.css";
import "./styles.css";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { isTauri } from "@tauri-apps/api/core";
import { App } from "./App";
import { DesktopApp } from "./DesktopApp";
import { createTauriApi } from "./tauriApi";
import { readToken } from "./api";

// The token is read once, when the page loads. It is not read again after that.
const token = readToken(window.location.search);
// The desktop window is detected once, when the page loads. isTauri is exported at core.d.ts line 445.
const desktopApi = isTauri() ? createTauriApi() : null;

const root = document.getElementById("root");
if (!root) {
  throw new Error("index.html has no element with id root");
}

createRoot(root).render(
  <StrictMode>
    {desktopApi !== null ? <DesktopApp api={desktopApi} /> : <App token={token} />}
  </StrictMode>,
);
