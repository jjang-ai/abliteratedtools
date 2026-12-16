// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import fs from "node:fs";
import path from "node:path";

const desktopPkg = JSON.parse(
  fs.readFileSync(path.resolve(__dirname, "./package.json"), "utf8")
) as { version?: string };

export default defineConfig({
  plugins: [react()],
  define: {
    __APP_VERSION__: JSON.stringify(desktopPkg.version || "0.1.0"),
  },
  clearScreen: false,
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src"),
    },
  },
  server: {
    port: 1420,
    strictPort: true,
    watch: {
      ignored: ["**/src-tauri/**"],
    },
  },
  build: {
    // `vendor-monaco` bundles Monaco core offline to satisfy strict zero-CDN CSP (~3.35 MB minified).
    chunkSizeWarningLimit: 3500,
    rollupOptions: {
      output: {
        manualChunks(id) {
          const norm = id.replace(/\\/g, "/");
          if (
            (norm.includes("node_modules/monaco-editor/esm/vs/basic-languages/") ||
              norm.includes("node_modules/monaco-editor/esm/vs/language/")) &&
            !norm.endsWith(".contribution.js")
          ) {
            return "vendor-monaco-langs";
          }
          if (norm.includes("node_modules/monaco-editor") || norm.includes("node_modules/@monaco-editor")) {
            return "vendor-monaco";
          }
          if (norm.includes("node_modules/@xterm/")) {
            return "vendor-xterm";
          }
          if (norm.includes("node_modules/lucide-react")) {
            return "vendor-icons";
          }
          if (
            norm.includes("node_modules/react/") ||
            norm.includes("node_modules/react-dom/") ||
            norm.includes("node_modules/scheduler/") ||
            norm.includes("node_modules/zustand/")
          ) {
            return "vendor-react";
          }
          return undefined;
        },
      },
    },
  },
});
