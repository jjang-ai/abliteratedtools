// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import React from "react";
import ReactDOM from "react-dom/client";
import { loader } from "@monaco-editor/react";
import * as monaco from "monaco-editor";
import { applyThemeToDocument, sanitizeSafeCustomThemeOverrides } from "@abliterated/theme";
import { useWorkbenchStore } from "./stores/useWorkbenchStore";
import "./styles/workbench.css";
import { App } from "./app/App";

// Bundle Monaco locally so it loads instantly offline and complies with strict CSP (no jsDelivr CDN)
loader.config({ monaco });

// Apply persisted theme tokens & custom overrides synchronously before first paint (zero FOUC)
const initSettings = useWorkbenchStore.getState().settings;
applyThemeToDocument(initSettings.themeId, {
  accentIntensity: initSettings.accentIntensity,
  uiFontSize: initSettings.uiFontSize,
  uiZoom: initSettings.uiZoom,
  highContrastBorders: initSettings.highContrastBorders,
  reducedMotion: initSettings.reducedMotion,
  alwaysFocusRings: initSettings.alwaysFocusRings,
});
const safeBootOverrides = sanitizeSafeCustomThemeOverrides(initSettings.customThemeOverrides);
if (safeBootOverrides) {
  for (const [k, v] of Object.entries(safeBootOverrides)) {
    if (initSettings.highContrastBorders && (k === "--border-hairline" || k === "--border-strong")) {
      continue;
    }
    document.documentElement.style.setProperty(k, v);
  }
}

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
